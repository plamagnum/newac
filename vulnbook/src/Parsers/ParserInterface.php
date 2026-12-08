<?php

declare(strict_types=1);

namespace VulnBook\Parsers;

interface ParserInterface
{
    /** Коротке ім'я формату: nmap_xml, nmap_json, ffuf, nuclei. */
    public static function name(): string;

    /**
     * Розбирає вміст файлу звіту.
     *
     * @throws ParseException якщо формат не розпізнано або з файлу нічого не вдалося витягти
     */
    public function parse(string $rawContent): ParseResult;
}
