<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * Minimal but strict input validator.
 *
 * $rules = ['email' => 'required|email|max:190', 'severity' => 'in:LOW,MEDIUM,HIGH,CRITICAL']
 */
final class Validator
{
    private array $errors = [];

    public function __construct(private array $data, private array $rules) {}

    public static function make(array $data, array $rules): self
    {
        return new self($data, $rules);
    }

    public function validate(): bool
    {
        foreach ($this->rules as $field => $ruleString) {
            $value = $this->data[$field] ?? null;
            foreach (explode('|', $ruleString) as $rule) {
                $param = null;
                if (str_contains($rule, ':')) [$rule, $param] = explode(':', $rule, 2);
                $this->apply($field, $value, $rule, $param);
            }
        }
        return empty($this->errors);
    }

    private function apply(string $f, mixed $v, string $rule, ?string $p): void
    {
        switch ($rule) {
            case 'required':
                if ($v === null || $v === '' || (is_array($v) && empty($v))) $this->errors[$f][] = "is required";
                break;
            case 'string':   if ($v !== null && !is_string($v))      $this->errors[$f][] = "must be a string"; break;
            case 'int':      if ($v !== null && filter_var($v, FILTER_VALIDATE_INT) === false) $this->errors[$f][] = "must be an integer"; break;
            case 'numeric':  if ($v !== null && !is_numeric($v))     $this->errors[$f][] = "must be numeric"; break;
            case 'bool':     if ($v !== null && !is_bool($v) && !in_array($v, [0,1,'0','1','true','false'], true)) $this->errors[$f][] = "must be boolean"; break;
            case 'array':    if ($v !== null && !is_array($v))       $this->errors[$f][] = "must be array"; break;
            case 'email':    if ($v !== null && !filter_var($v, FILTER_VALIDATE_EMAIL)) $this->errors[$f][] = "must be an email"; break;
            case 'url':      if ($v !== null && !filter_var($v, FILTER_VALIDATE_URL)) $this->errors[$f][] = "must be a URL"; break;
            case 'ip':       if ($v !== null && !filter_var($v, FILTER_VALIDATE_IP)) $this->errors[$f][] = "must be an IP"; break;
            case 'ulid':     if ($v !== null && !preg_match('/^[0-9A-HJKMNP-TV-Z]{26}$/', (string)$v)) $this->errors[$f][] = "must be a ULID"; break;
            case 'max':      if ($v !== null && is_string($v) && mb_strlen($v) > (int)$p) $this->errors[$f][] = "max length $p"; break;
            case 'min':      if ($v !== null && is_string($v) && mb_strlen($v) < (int)$p) $this->errors[$f][] = "min length $p"; break;
            case 'in':       if ($v !== null && !in_array((string)$v, explode(',', (string)$p), true)) $this->errors[$f][] = "must be one of: $p"; break;
            case 'regex':    if ($v !== null && !preg_match($p, (string)$v)) $this->errors[$f][] = "invalid format"; break;
            case 'json':     if ($v !== null && is_string($v) && json_decode($v) === null && json_last_error() !== JSON_ERROR_NONE) $this->errors[$f][] = "invalid JSON"; break;
        }
    }

    public function errors(): array { return $this->errors; }

    public function passes(): bool { return $this->validate(); }

    public function fails(): bool { return !$this->validate(); }
}
