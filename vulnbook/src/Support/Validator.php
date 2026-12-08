<?php

declare(strict_types=1);

namespace VulnBook\Support;

use VulnBook\Http\HttpException;

/**
 * Мінімальна валідація вхідних JSON-даних.
 * У результат потрапляють лише поля, присутні у вхідних даних (зручно для PATCH).
 */
final class Validator
{
    /** @var array<string, string> */
    private array $errors = [];
    /** @var array<string, mixed> */
    private array $clean = [];

    /** @param array<string, mixed> $data */
    public function __construct(private readonly array $data)
    {
    }

    /** Рядок; порожній рядок перетворюється на NULL (для необов'язкових полів). */
    public function string(string $field, int $maxLength, bool $required = false, bool $nullable = true): self
    {
        if (!$this->present($field, $required)) {
            return $this;
        }
        $required = $required || !$nullable;
        $value = $this->data[$field];
        if ($value === null) {
            $this->setEmpty($field, $required);
            return $this;
        }
        if (is_int($value) || is_float($value)) {
            $value = (string) $value;
        }
        if (!is_string($value)) {
            $this->errors[$field] = 'Must be a string';
            return $this;
        }
        if (!mb_check_encoding($value, 'UTF-8')) {
            $this->errors[$field] = 'Must be valid UTF-8';
            return $this;
        }
        $value = trim($value);
        if ($value === '') {
            $this->setEmpty($field, $required);
            return $this;
        }
        if (mb_strlen($value) > $maxLength) {
            $this->errors[$field] = "Must be at most {$maxLength} characters";
            return $this;
        }
        $this->clean[$field] = $value;
        return $this;
    }

    /** @param list<string> $allowed */
    public function enum(string $field, array $allowed, bool $required = false, bool $nullable = false): self
    {
        if (!$this->present($field, $required)) {
            return $this;
        }
        $value = $this->data[$field];
        if (($value === null || $value === '') && $nullable && !$required) {
            $this->clean[$field] = null;
            return $this;
        }
        if (!is_string($value) || !in_array($value, $allowed, true)) {
            $this->errors[$field] = 'Must be one of: ' . implode(', ', $allowed);
            return $this;
        }
        $this->clean[$field] = $value;
        return $this;
    }

    public function int(string $field, ?int $min = null, ?int $max = null, bool $required = false, bool $nullable = true): self
    {
        if (!$this->present($field, $required)) {
            return $this;
        }
        $value = $this->data[$field];
        if (($value === null || $value === '') && $nullable && !$required) {
            $this->clean[$field] = null;
            return $this;
        }
        if (is_string($value) && preg_match('/^-?\d{1,18}$/', $value)) {
            $value = (int) $value;
        }
        if (!is_int($value)) {
            $this->errors[$field] = 'Must be an integer';
            return $this;
        }
        if (($min !== null && $value < $min) || ($max !== null && $value > $max)) {
            $this->errors[$field] = 'Out of range';
            return $this;
        }
        $this->clean[$field] = $value;
        return $this;
    }

    /** Тег-список через кому: обрізає пробіли, прибирає дублікати й порожні. */
    public function tags(string $field, int $maxLength = 255): self
    {
        if (!$this->present($field, false)) {
            return $this;
        }
        $value = $this->data[$field];
        if (is_array($value)) {
            $value = implode(',', array_filter($value, 'is_string'));
        }
        if ($value === null || $value === '') {
            $this->clean[$field] = null;
            return $this;
        }
        if (!is_string($value)) {
            $this->errors[$field] = 'Must be a comma-separated string or an array of strings';
            return $this;
        }
        $parts = array_values(array_unique(array_filter(
            array_map(static fn (string $t): string => mb_strtolower(trim($t)), explode(',', $value)),
            static fn (string $t): bool => $t !== '',
        )));
        $joined = implode(',', $parts);
        if (mb_strlen($joined) > $maxLength) {
            $this->errors[$field] = "Must be at most {$maxLength} characters";
            return $this;
        }
        $this->clean[$field] = $joined === '' ? null : $joined;
        return $this;
    }

    /** @return array<string, mixed> */
    public function validated(): array
    {
        if ($this->errors !== []) {
            throw HttpException::validation($this->errors);
        }
        return $this->clean;
    }

    private function setEmpty(string $field, bool $required): void
    {
        if ($required) {
            $this->errors[$field] = 'Field is required';
        } else {
            $this->clean[$field] = null;
        }
    }

    private function present(string $field, bool $required): bool
    {
        if (array_key_exists($field, $this->data)) {
            return true;
        }
        if ($required) {
            $this->errors[$field] = 'Field is required';
        }
        return false;
    }
}
