<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * Minimal CBOR (RFC 8949) decoder — only what WebAuthn needs.
 *
 * Supports unsigned/negative integers, byte strings, text strings, arrays,
 * maps, tags (passed through), and the simple values false/true/null plus
 * IEEE-754 half/single/double floats. Indefinite-length items are not used by
 * WebAuthn authenticators and are rejected.
 *
 * decodeFirst() returns the first decoded value and, by reference, the number
 * of bytes consumed — needed because attestationObject embeds authData as a
 * byte string of known length followed by trailing bytes the caller slices.
 */
final class Cbor
{
    public static function decode(string $data): mixed
    {
        $offset = 0;
        $value = self::decodeFirst($data, $offset);
        return $value;
    }

    /** @param int $offset advanced past the decoded item */
    public static function decodeFirst(string $data, int &$offset): mixed
    {
        if ($offset >= strlen($data)) throw new \RuntimeException('CBOR: unexpected end');
        $ib = ord($data[$offset]);
        $major = $ib >> 5;
        $minor = $ib & 0x1F;
        $offset++;

        $val = self::readLength($data, $offset, $minor, $major);

        switch ($major) {
            case 0: // unsigned int
                return $val;
            case 1: // negative int
                return -1 - $val;
            case 2: // byte string
                return self::readBytes($data, $offset, (int)$val);
            case 3: // text string
                return self::readBytes($data, $offset, (int)$val);
            case 4: // array
                $arr = [];
                for ($i = 0; $i < $val; $i++) $arr[] = self::decodeFirst($data, $offset);
                return $arr;
            case 5: // map
                $map = [];
                for ($i = 0; $i < $val; $i++) {
                    $k = self::decodeFirst($data, $offset);
                    $v = self::decodeFirst($data, $offset);
                    $map[is_int($k) ? $k : (string)$k] = $v;
                }
                return $map;
            case 6: // tag — decode and return tagged content
                return self::decodeFirst($data, $offset);
            case 7: // simple / float
                return self::simple($minor, $val);
            default:
                throw new \RuntimeException('CBOR: bad major type');
        }
    }

    private static function readLength(string $data, int &$offset, int $minor, int $major): int|float
    {
        if ($minor < 24) return $minor;
        if ($minor === 24) { $v = ord($data[$offset]); $offset += 1; return $v; }
        if ($minor === 25) { $v = unpack('n', substr($data, $offset, 2))[1]; $offset += 2; return $v; }
        if ($minor === 26) { $v = unpack('N', substr($data, $offset, 4))[1]; $offset += 4; return $v; }
        if ($minor === 27) {
            // 64-bit length. For major 7 this is a double; otherwise a count.
            if ($major === 7) { $v = unpack('E', substr($data, $offset, 8))[1]; $offset += 8; return $v; }
            $parts = unpack('Nhi/Nlo', substr($data, $offset, 8));
            $offset += 8;
            return $parts['hi'] * 4294967296 + $parts['lo'];
        }
        throw new \RuntimeException('CBOR: indefinite/reserved length unsupported');
    }

    private static function readBytes(string $data, int &$offset, int $len): string
    {
        if ($offset + $len > strlen($data)) throw new \RuntimeException('CBOR: truncated string');
        $s = substr($data, $offset, $len);
        $offset += $len;
        return $s;
    }

    private static function simple(int $minor, int|float $val): mixed
    {
        return match ($minor) {
            20 => false,
            21 => true,
            22, 23 => null,       // null / undefined
            25, 26, 27 => $val,   // half/single/double float value already read
            default => $val,
        };
    }
}
