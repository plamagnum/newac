<?php

declare(strict_types=1);

namespace VulnBook\Controllers;

use PDO;
use VulnBook\Http\HttpException;
use VulnBook\Http\Request;
use VulnBook\Http\Response;
use VulnBook\Parsers\ParseException;
use VulnBook\Parsers\ParserRegistry;
use VulnBook\Parsers\ParseResult;
use VulnBook\Services\ImportService;
use VulnBook\Support\Db;

/**
 * Імпорт звітів сканерів (multipart/form-data: file + parser=auto|nmap_xml|nmap_json|ffuf|nuclei).
 * Файл не зберігається на диску: читається з тимчасового файлу PHP і одразу розбирається.
 */
final class ImportController
{
    public const MAX_BYTES = 50 * 1024 * 1024;

    public function __construct(private readonly PDO $db)
    {
    }

    /** GET /api/import/parsers */
    public function parsers(Request $request): Response
    {
        return Response::json(['items' => ['auto', ...ParserRegistry::names()], 'max_bytes' => self::MAX_BYTES]);
    }

    /** POST /api/hosts/{id}/import — усе з файлу додається до цього хоста. */
    public function importIntoHost(Request $request): Response
    {
        $hostId = $request->param('id');
        if (!Db::exists($this->db, 'hosts', $hostId)) {
            throw HttpException::notFound('Host');
        }
        [$filename, $result] = $this->parseUpload($request);
        $stats = (new ImportService($this->db))->importIntoHost($hostId, $result, $filename);
        return Response::json(['filename' => $filename, 'parser' => $result->parser] + $stats, 201);
    }

    /** POST /api/import — дані розкладаються по хостах (існуючі знаходяться за IP/ім'ям, нові створюються). */
    public function importAuto(Request $request): Response
    {
        $projectId = null;
        $rawProject = $request->form['project_id'] ?? null;
        if (is_string($rawProject) && $rawProject !== '') {
            if (!ctype_digit($rawProject) || !Db::exists($this->db, 'projects', (int) $rawProject)) {
                throw HttpException::validation(['project_id' => 'Project does not exist']);
            }
            $projectId = (int) $rawProject;
        }
        [$filename, $result] = $this->parseUpload($request);
        $stats = (new ImportService($this->db))->importAuto($result, $projectId, $filename);
        return Response::json(['filename' => $filename, 'parser' => $result->parser] + $stats, 201);
    }

    /** @return array{0: string, 1: ParseResult} */
    private function parseUpload(Request $request): array
    {
        if (!str_starts_with($request->header('content-type'), 'multipart/form-data')) {
            throw new HttpException(415, 'Expected multipart/form-data with a "file" field');
        }
        $file = $request->files['file'] ?? null;
        if ($file === null && (int) $request->header('content-length') > self::MAX_BYTES) {
            // Перевищено post_max_size: PHP відкидає тіло повністю
            throw new HttpException(413, 'File is too large (max 50 MB)');
        }
        if (!is_array($file) || !isset($file['error']) || is_array($file['error'])) {
            throw HttpException::validation(['file' => 'Exactly one file is required in the "file" field']);
        }
        match ((int) $file['error']) {
            UPLOAD_ERR_OK => null,
            UPLOAD_ERR_INI_SIZE, UPLOAD_ERR_FORM_SIZE => throw new HttpException(413, 'File is too large (max 50 MB)'),
            UPLOAD_ERR_NO_FILE => throw HttpException::validation(['file' => 'No file uploaded']),
            UPLOAD_ERR_PARTIAL => throw HttpException::validation(['file' => 'File was only partially uploaded']),
            default => throw new HttpException(500, 'Upload failed (server error ' . (int) $file['error'] . ')'),
        };
        $tmp = (string) $file['tmp_name'];
        if (!is_uploaded_file($tmp)) {
            throw HttpException::validation(['file' => 'Invalid upload']);
        }
        $size = (int) ($file['size'] ?? 0);
        if ($size === 0) {
            throw HttpException::validation(['file' => 'File is empty']);
        }
        if ($size > self::MAX_BYTES) {
            throw new HttpException(413, 'File is too large (max 50 MB)');
        }

        $filename = self::cleanFilename((string) ($file['name'] ?? 'upload'));
        $raw = file_get_contents($tmp);
        if ($raw === false) {
            throw new HttpException(500, 'Cannot read uploaded file');
        }

        $parser = $request->form['parser'] ?? 'auto';
        if (!is_string($parser) || !in_array($parser, ['auto', ...ParserRegistry::names()], true)) {
            throw HttpException::validation(['parser' => 'Must be one of: auto, ' . implode(', ', ParserRegistry::names())]);
        }

        try {
            if ($parser === 'auto') {
                $parser = ParserRegistry::detect($raw, $filename);
            }
            $result = ParserRegistry::create($parser)->parse($raw);
        } catch (ParseException $e) {
            throw new HttpException(422, $e->getMessage(), ['parser' => $parser]);
        }
        return [$filename, $result];
    }

    private static function cleanFilename(string $name): string
    {
        $name = basename(str_replace('\\', '/', $name));
        $name = preg_replace('/[\x00-\x1F\x7F]/u', '', $name) ?? '';
        if (!mb_check_encoding($name, 'UTF-8')) {
            $name = mb_convert_encoding($name, 'UTF-8', 'UTF-8');
        }
        $name = trim($name);
        return $name === '' ? 'upload' : mb_substr($name, 0, 255);
    }
}
