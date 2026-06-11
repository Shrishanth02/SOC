<?php
declare(strict_types=1);

namespace Spectranox\Modules\Reports;

/**
 * Dependency-free PDF writer (real binary PDF, no Composer/FPDF).
 * Supports Helvetica/Helvetica-Bold text, headings, key/value lines, simple
 * tables, and automatic pagination. Letter page (612x792 pt).
 */
final class Pdf
{
    private array $pages = [];
    private string $cur = '';
    private float $y = 0.0;
    private int $pageW = 612;
    private int $pageH = 792;
    private float $margin = 50.0;

    public function __construct(private string $brand = 'Spectranox', private string $sub = '')
    {
        $this->startPage();
        $this->banner();
    }

    private function startPage(): void
    {
        if ($this->cur !== '') $this->pages[] = $this->cur;
        $this->cur = '';
        $this->y = $this->pageH - $this->margin;
    }

    private function banner(): void
    {
        $this->line($this->brand, 20, true);
        if ($this->sub !== '') { $this->line($this->sub, 9, false, 0, '0.4 0.4 0.4'); }
        $this->rule();
        $this->space(4);
    }

    private function esc(string $s): string
    {
        // Latin-1 for the standard 14 fonts; drop chars outside it.
        if (function_exists('iconv')) {
            $conv = @iconv('UTF-8', 'Windows-1252//TRANSLIT//IGNORE', $s);
            if ($conv !== false) $s = $conv;
            else $s = preg_replace('/[^\x20-\x7E]/', '', $s);
        } else {
            $s = preg_replace('/[^\x20-\x7E]/', '', $s);
        }
        return str_replace(['\\', '(', ')', "\r", "\n"], ['\\\\', '\\(', '\\)', '', ' '], (string)$s);
    }

    private function ensure(float $need = 16.0): void
    {
        if ($this->y - $need < $this->margin) { $this->startPage(); }
    }

    /** A line of text. $color is "r g b" 0..1 or null for black. */
    public function line(string $text, float $size = 10, bool $bold = false, float $indent = 0, ?string $color = null): void
    {
        $this->ensure($size + 6);
        $font = $bold ? 'F2' : 'F1';
        $x = $this->margin + $indent;
        $col = $color ? "$color rg\n" : "0 0 0 rg\n";
        $this->cur .= $col . "BT /$font $size Tf 1 0 0 1 $x {$this->y} Tm (" . $this->esc($text) . ") Tj ET\n";
        $this->y -= $size + 5;
    }

    public function heading(string $text): void
    {
        $this->space(8);
        $this->ensure(20);
        $this->line($text, 13, true, 0, '0.04 0.45 0.6');
        $this->y += 2;
        $this->rule();
        $this->space(2);
    }

    /** Key/value pair on one line. */
    public function kv(string $k, string $v): void
    {
        $this->ensure(16);
        $x1 = $this->margin; $x2 = $this->margin + 200;
        $this->cur .= "0 0 0 rg\nBT /F1 10 Tf 1 0 0 1 $x1 {$this->y} Tm (" . $this->esc($k) . ") Tj ET\n";
        $this->cur .= "BT /F2 10 Tf 1 0 0 1 $x2 {$this->y} Tm (" . $this->esc($v) . ") Tj ET\n";
        $this->y -= 16;
    }

    /** A table row. $widths are column widths in points. */
    public function row(array $cols, array $widths, float $size = 9, bool $bold = false): void
    {
        $this->ensure($size + 6);
        $font = $bold ? 'F2' : 'F1';
        $x = $this->margin;
        $this->cur .= "0 0 0 rg\n";
        foreach (array_values($cols) as $i => $c) {
            $w = $widths[$i] ?? 100;
            $maxChars = max(4, (int)($w / ($size * 0.5)));
            $txt = substr((string)$c, 0, $maxChars);
            $this->cur .= "BT /$font $size Tf 1 0 0 1 $x {$this->y} Tm (" . $this->esc($txt) . ") Tj ET\n";
            $x += $w;
        }
        $this->y -= $size + 6;
    }

    public function space(float $h = 8): void { $this->y -= $h; }

    private function rule(): void
    {
        $x1 = $this->margin; $x2 = $this->pageW - $this->margin; $yy = $this->y + 2;
        $this->cur .= "0.85 0.85 0.85 RG 0.6 w $x1 $yy m $x2 $yy l S\n";
        $this->y -= 6;
    }

    public function output(): string
    {
        $this->pages[] = $this->cur;
        $n = count($this->pages);

        $objs = [];
        $objs[1] = "<< /Type /Catalog /Pages 2 0 R >>";
        $kids = [];
        for ($i = 0; $i < $n; $i++) $kids[] = (5 + $i * 2) . " 0 R";
        $objs[2] = "<< /Type /Pages /Count $n /Kids [" . implode(' ', $kids) . "] >>";
        $objs[3] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>";
        $objs[4] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>";
        for ($i = 0; $i < $n; $i++) {
            $pageNum = 5 + $i * 2; $contentNum = 6 + $i * 2;
            $objs[$pageNum] = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {$this->pageW} {$this->pageH}] "
                . "/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents $contentNum 0 R >>";
            $stream = $this->pages[$i];
            $objs[$contentNum] = "<< /Length " . strlen($stream) . " >>\nstream\n$stream\nendstream";
        }

        ksort($objs);
        $maxObj = array_key_last($objs);
        $pdf = "%PDF-1.4\n";
        $offsets = [];
        for ($id = 1; $id <= $maxObj; $id++) {
            $offsets[$id] = strlen($pdf);
            $pdf .= "$id 0 obj\n" . ($objs[$id] ?? "<< >>") . "\nendobj\n";
        }
        $xrefPos = strlen($pdf);
        $pdf .= "xref\n0 " . ($maxObj + 1) . "\n";
        $pdf .= "0000000000 65535 f \n";
        for ($id = 1; $id <= $maxObj; $id++) {
            $pdf .= sprintf("%010d 00000 n \n", $offsets[$id]);
        }
        $pdf .= "trailer\n<< /Size " . ($maxObj + 1) . " /Root 1 0 R >>\nstartxref\n$xrefPos\n%%EOF";
        return $pdf;
    }
}
