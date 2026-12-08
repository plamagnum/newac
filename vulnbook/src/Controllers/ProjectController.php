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

final class ProjectController
{
    public const KINDS = ['pentest', 'ctf', 'bugbounty', 'lab', 'other'];

    public function __construct(private readonly PDO $db)
    {
    }

    /** GET /api/projects */
    public function index(Request $request): Response
    {
        $rows = $this->db->query(
            'SELECT p.*, (SELECT COUNT(*) FROM hosts h WHERE h.project_id = p.id) AS hosts_count
             FROM projects p ORDER BY p.name'
        )->fetchAll();
        return Response::json(['items' => $rows]);
    }

    /** POST /api/projects */
    public function store(Request $request): Response
    {
        $data = $this->validate($request->json(), true);
        try {
            $id = Db::insert($this->db, 'projects', $data);
        } catch (PDOException $e) {
            throw Db::isDuplicateKey($e) ? new HttpException(409, 'Project with this name already exists') : $e;
        }
        return Response::json($this->find($id), 201);
    }

    /** PATCH /api/projects/{id} */
    public function update(Request $request): Response
    {
        $id = $request->param('id');
        $this->find($id);
        $data = $this->validate($request->json(), false);
        if ($data !== []) {
            [$set, $values] = Db::setClause($data);
            try {
                $this->db->prepare("UPDATE projects SET {$set} WHERE id = ?")->execute([...$values, $id]);
            } catch (PDOException $e) {
                throw Db::isDuplicateKey($e) ? new HttpException(409, 'Project with this name already exists') : $e;
            }
        }
        return Response::json($this->find($id));
    }

    /** DELETE /api/projects/{id} — хости лишаються, project_id стає NULL. */
    public function destroy(Request $request): Response
    {
        $stmt = $this->db->prepare('DELETE FROM projects WHERE id = ?');
        $stmt->execute([$request->param('id')]);
        if ($stmt->rowCount() === 0) {
            throw HttpException::notFound('Project');
        }
        return Response::noContent();
    }

    private function find(int $id): array
    {
        $stmt = $this->db->prepare(
            'SELECT p.*, (SELECT COUNT(*) FROM hosts h WHERE h.project_id = p.id) AS hosts_count
             FROM projects p WHERE p.id = ?'
        );
        $stmt->execute([$id]);
        $row = $stmt->fetch();
        if (!$row) {
            throw HttpException::notFound('Project');
        }
        return $row;
    }

    private function validate(array $input, bool $creating): array
    {
        return (new Validator($input))
            ->string('name', 120, $creating, nullable: false)
            ->enum('kind', self::KINDS)
            ->string('description', 65535)
            ->validated();
    }
}
