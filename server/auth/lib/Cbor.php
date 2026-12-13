<?php
declare(strict_types=1);

/**
 * Minimálny CBOR dekóder pre WebAuthn (attestationObject, COSE kľúče).
 * Bajtové reťazce vracia ako PHP string, textové tiež – volajúci vie, čo čaká.
 */
final class Cbor
{
    public static function decode(string $data, int &$offset = 0)
    {
        return self::item($data, $offset);
    }

    private static function need(string $data, int $offset, int $len): void
    {
        if ($offset + $len > strlen($data)) {
            throw new RuntimeException('CBOR: neočakávaný koniec dát.');
        }
    }

    private static function length(string $data, int &$offset, int $info): int
    {
        if ($info < 24) {
            return $info;
        }
        $sizes = [24 => 1, 25 => 2, 26 => 4, 27 => 8];
        if (!isset($sizes[$info])) {
            throw new RuntimeException('CBOR: nepodporovaná dĺžka.');
        }
        $n = $sizes[$info];
        self::need($data, $offset, $n);
        $v = 0;
        for ($i = 0; $i < $n; $i++) {
            $v = ($v << 8) | ord($data[$offset + $i]);
        }
        $offset += $n;
        return $v;
    }

    private static function item(string $data, int &$offset)
    {
        self::need($data, $offset, 1);
        $b = ord($data[$offset++]);
        $major = $b >> 5;
        $info = $b & 0x1f;

        switch ($major) {
            case 0:
                return self::length($data, $offset, $info);
            case 1:
                return -1 - self::length($data, $offset, $info);
            case 2:
            case 3:
                $len = self::length($data, $offset, $info);
                self::need($data, $offset, $len);
                $s = substr($data, $offset, $len);
                $offset += $len;
                return $s;
            case 4:
                $len = self::length($data, $offset, $info);
                $arr = [];
                for ($i = 0; $i < $len; $i++) {
                    $arr[] = self::item($data, $offset);
                }
                return $arr;
            case 5:
                $len = self::length($data, $offset, $info);
                $map = [];
                for ($i = 0; $i < $len; $i++) {
                    $k = self::item($data, $offset);
                    $map[$k] = self::item($data, $offset);
                }
                return $map;
            case 6:
                self::length($data, $offset, $info); // tag – ignorujeme
                return self::item($data, $offset);
            case 7:
                return match ($info) {
                    20 => false,
                    21 => true,
                    22, 23 => null,
                    25 => (self::length($data, $offset, 25) & 0) ?: 0.0,
                    26 => unpack('G', self::take($data, $offset, 4))[1],
                    27 => unpack('E', self::take($data, $offset, 8))[1],
                    default => throw new RuntimeException('CBOR: nepodporovaná hodnota.'),
                };
        }
        throw new RuntimeException('CBOR: neznámy typ.');
    }

    private static function take(string $data, int &$offset, int $n): string
    {
        self::need($data, $offset, $n);
        $s = substr($data, $offset, $n);
        $offset += $n;
        return $s;
    }
}
