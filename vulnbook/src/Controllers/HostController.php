<?php

declare(strict_types=1);

namespace VulnBook\Controllers;

use PDO;
use PDOException;
use VulnBook\Http\HttpException;
use VulnBook\Http\Request;
use VulnBook\Http\Response;
use VulnBook\Support\Db;
use VulnBook\Support\Validator;

final class HostController
{
    public const STATUSES = ['new', 'in_progress', 'done', 'archived'];

    private const SEVERITY_ORDER = "'info','low','medium','high','critical'";

    private const LIST_COLUMNS = "
        h.id, h.project_id, p.name AS project_name, h.name, h.address, h.hostname, h.os,
        h.status, h.tags, h.created_at, h.updated_at,
        (SELECT COUNT(*) FROM services s WHERE s.host_id = h.id AND s.state = 'open') AS open_ports,
        (SELECT COUNT(*) FROM findings f WHERE f.host_id = h.id AND f.status <> 'false_positive') AS findings_count,
        (SELECT ELT(MAX(FIELD(f.severity, " . self::SEVERITY_ORDER . ")), " . self::SEVERITY_ORDER . ")
           FROM findings f WHERE f.host_id = h.id AND f.status NOT IN ('false_positive', 'fixed')) AS max_severity,
        (SELECT COUNT(*) FROM credentials c WHERE c.host_id = h.id) AS credentials_count";

    public function __construct(private readonly PDO $db)
    {
    }

    /** GET /api/hosts?status=&project_id=&tag=&q= */
    public function index(Request $request): Response
    {
        $where = [];
        $args = [];

        if (($status = $request->queryString('status')) !== null) {
            if (!in_array($status, self::STATUSES, true)) {
                throw HttpException::validation(['status' => 'Must be one of: ' . implode(', ', self::STATUSES)]);
            }
            $where[] = 'h.status = ?';
            $args[] = $status;
        }
        if (($project = $request->queryString('project_id')) !== null) {
            if ($project === 'none') {
                $where[] = 'h.project_id IS NULL';
            } elseif (ctype_digit($project)) {
                $where[] = 'h.project_id = ?';
                $args[] = (int) $project;
            } else {
                throw HttpException::validation(['project_id' => 'Must be an integer or "none"']);
            }
        }
        if (($tag = $request->queryString('tag')) !== null) {
            $where[] = 'FIND_IN_SET(?, h.tags) > 0';
            $args[] = mb_strtolower($tag);
        }
        if (($q = $request->queryString('q')) !== null) {
            $like = '%' . addcslashes($q, '%_\\') . '%';
            $where[] = '(h.name LIKE ? OR h.address LIKE ? OR h.hostname LIKE ?)';
            array_push($args, $like, $like, $like);
        }

        $sql = 'SELECT ' . self::LIST_COLUMNS . ' FROM hosts h LEFT JOIN projects p ON p.id = h.project_id';
        if ($where !== []) {
            $sql .= ' WHERE ' . implode(' AND ', $where);
        }
        $sql .= ' ORDER BY h.updated_at DESC, h.id DESC';

        $stmt = $this->db->prepare($sql);
        $stmt->execute($args);
        return Response::json(['items' => $stmt->fetchAll()]);
    }

    /** POST /api/hosts */
    public function store(Request $request): Response
    {
        $data = $this->validate($request->json(), true);
        try {
            $id = Db::insert($this->db, 'hosts', $data);
        } catch (PDOException $e) {
            throw Db::isDuplicateKey($e) ? new HttpException(409, 'Host with this name already exists') : $e;
        }
        return Response::json($this->detail($id), 201);
    }

    /** GET /api/hosts/{id} — повна картка з усіма пов'язаними даними. */
    public function show(Request $request): Response
    {
        return Response::json($this->detail($request->param('id')));
    }

    /** PATCH /api/hosts/{id} */
    public function update(Request $request): Response
    {
        $id = $request->param('id');
        if (!Db::exists($this->db, 'hosts', $id)) {
            throw HttpException::notFound('Host');
        }
        $data = $this->validate($request->json(), false);
        if ($data !== []) {
            [$set, $values] = Db::setClause($data);
            try {
                $this->db->prepare("UPDATE hosts SET {$set} WHERE id = ?")->execute([...$values, $id]);
            } catch (PDOException $e) {
                throw Db::isDuplicateKey($e) ? new HttpException(409, 'Host with this name already exists') : $e;
            }
        }
        return Response::json($this->detail($id));
    }

    /** DELETE /api/hosts/{id} — каскадно видаляє сервіси, знахідки, credentials тощо. */
    public function destroy(Request $request): Response
    {
        $stmt = $this->db->prepare('DELETE FROM hosts WHERE id = ?');
        $stmt->execute([$request->param('id')]);
        if ($stmt->rowCount() === 0) {
            throw HttpException::notFound('Host');
        }
        return Response::noContent();
    }

    public function detail(int $id): array
    {
        $stmt = $this->db->prepare(
            'SELECT ' . self::LIST_COLUMNS . ', h.notes FROM hosts h LEFT JOIN projects p ON p.id = h.project_id WHERE h.id = ?'
        );
        $stmt->execute([$id]);
        $host = $stmt->fetch();
        if (!$host) {
            throw HttpException::notFound('Host');
        }

        $services = $this->rows(
            'SELECT * FROM services WHERE host_id = ? ORDER BY INET6_ATON(ip), ip, port, protocol',
            $id,
        );
        foreach ($services as &$service) {
            $service['nse_scripts'] = $service['nse_scripts'] === null
                ? []
                : (json_decode((string) $service['nse_scripts'], true) ?: []);
        }
        unset($service);

        $host['services'] = $services;
        $host['findings'] = $this->rows(
            'SELECT f.*, c.name AS catalog_name FROM findings f
             LEFT JOIN vuln_catalog c ON c.id = f.catalog_id
             WHERE f.host_id = ?
             ORDER BY f.status IN (\'false_positive\', \'fixed\'), FIELD(f.severity, ' . self::SEVERITY_ORDER . ') DESC, f.created_at',
            $id,
        );
        $host['credentials'] = $this->rows('SELECT * FROM credentials WHERE host_id = ? ORDER BY created_at', $id);
        $host['web_paths'] = $this->rows('SELECT * FROM web_paths WHERE host_id = ? ORDER BY url', $id);
        $host['links'] = $this->rows('SELECT * FROM links WHERE host_id = ? ORDER BY created_at DESC', $id);
        $host['imports'] = $this->rows('SELECT * FROM scan_imports WHERE host_id = ? ORDER BY imported_at DESC', $id);

        return $host;
    }

    private function rows(string $sql, int $id): array
    {
        $stmt = $this->db->prepare($sql);
        $stmt->execute([$id]);
        return $stmt->fetchAll();
    }

    private function validate(array $input, bool $creating): array
    {
        $data = (new Validator($input))
            ->string('name', 120, $creating, nullable: false)
            ->int('project_id', 1)
            ->string('address', 255)
            ->string('hostname', 255)
            ->string('os', 100)
            ->enum('status', self::STATUSES)
            ->tags('tags')
            ->string('notes', 1_000_000)
            ->validated();

        if (isset($data['project_id']) && !Db::exists($this->db, 'projects', $data['project_id'])) {
            throw HttpException::validation(['project_id' => 'Project does not exist']);
        }
        return $data;
    }
}
