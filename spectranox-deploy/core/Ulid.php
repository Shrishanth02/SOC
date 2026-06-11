<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * ULID — lexicographically sortable 26-character identifier.
 * (Crockford base32, 48-bit time + 80-bit randomness.)
 */
final class Ulid
{
    private const ENCODING = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

    public static function generate(): string
    {
        $time = (int)(microtime(true) * 1000);
        $timeChars = '';
        for ($i = 9; $i >= 0; $i--) {
            $mod = $time % 32;
            $timeChars = self::ENCODING[$mod] . $timeChars;
            $time = (int)($time / 32);
        }
        $randomChars = '';
        $bytes = random_bytes(10);
        for ($i = 0; $i < 16; $i++) {
            $randomChars .= self::ENCODING[ord($bytes[(int)($i / 8) * 5 % 10]) % 32];
        }
        // Better: 80-bit pure random encoded into 16 base32 chars
        $rand = '';
        for ($i = 0; $i < 16; $i++) {
            $rand .= self::ENCODING[random_int(0, 31)];
        }
        return $timeChars . $rand;
    }
}
