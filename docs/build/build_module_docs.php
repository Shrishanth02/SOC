<?php
/**
 * build_module_docs.php — generates one professional .docx per platform module
 * into docs/modules/.  Pure PHP (uses ooxml_lib.php). Every module document has a
 * fixed 13-section structure:
 *   1 Overview  2 Architecture  3 Data Flow  4 Navigation  5 User Guide
 *   6 Analyst Guide  7 Administrator Guide  8 Best Practices  9 Troubleshooting
 *   10 Security Considerations  11 Operational Procedures  12 Common Mistakes  13 FAQ
 *
 * Content is grounded in verified source evidence (routes, view/api/module files,
 * DB tables, RBAC). Unverified or absent behaviour is labelled explicitly.
 */
declare(strict_types=1);

require __DIR__ . '/ooxml_lib.php';

const DOC_VERSION = '1.0';
const DOC_DATE    = '2026-06-15';

// ─────────────── block-DSL renderer ───────────────
/** Render an array of DSL items into OOXML block strings. */
function render_items(array $items): array {
    $out = [];
    foreach ($items as $it) {
        $type = $it[0];
        switch ($type) {
            case 'p':    $out[] = text($it[1]); break;
            case 'note': $out[] = text($it[1], ['italic'=>true,'color'=>'595959']); break;
            case 'h3':   $out[] = h3($it[1]); break;
            case 'b':    foreach ($it[1] as $x) $out[] = is_array($x) ? bullet($x[0], $x[1]) : bullet($x); break;
            case 'n':    foreach ($it[1] as $x) $out[] = num($x); break;
            case 't':    $out[] = tableX($it[1], $it[2], $it[3]); break;
            case 'faq':
                foreach ($it[1] as $qa) {
                    $out[] = p(run('Q.  ', ['bold'=>true,'color'=>'2E75B6']).run($qa[0], ['bold'=>true]), ['after'=>20]);
                    $out[] = p(run('A.  ').run($qa[1]), ['after'=>120]);
                }
                break;
            case 'spacer': $out[] = spacer(); break;
        }
    }
    return $out;
}

// Fixed 13-section order
$SECTION_ORDER = [
    'Overview','Architecture','Data Flow','Navigation','User Guide','Analyst Guide',
    'Administrator Guide','Best Practices','Troubleshooting','Security Considerations',
    'Operational Procedures','Common Mistakes','FAQ',
];

/** Build the full block list for one module document. */
function build_module_doc(array $m, array $SECTION_ORDER): array {
    $body = [];
    $title = $m['name'];
    $subtitle = $m['subtitle'] ?? '';

    // Cover
    $body[] = text('', ['before'=>2200]);
    $body[] = p(run('SPECTRANOX', ['bold'=>true,'sz'=>48,'color'=>'1F3864']), ['align'=>'center']);
    $body[] = p(run('Module Guide', ['sz'=>26,'color'=>'2E75B6']), ['align'=>'center','before'=>80]);
    $body[] = p(run($title, ['bold'=>true,'sz'=>44,'color'=>'2E75B6']), ['align'=>'center','before'=>260]);
    if ($subtitle) $body[] = p(run($subtitle, ['sz'=>26,'color'=>'404040']), ['align'=>'center','before'=>100]);
    $body[] = p(run('Enterprise SOC / XDR Platform', ['italic'=>true,'sz'=>22,'color'=>'595959']), ['align'=>'center','before'=>120]);
    $body[] = text('', ['before'=>600]);
    $body[] = p(run('CONFIDENTIAL', ['bold'=>true,'sz'=>22,'color'=>'C00000']), ['align'=>'center']);
    $body[] = p(run('Version '.DOC_VERSION.'   ·   '.DOC_DATE, ['sz'=>20,'color'=>'595959']), ['align'=>'center','before'=>140]);

    // Document control + module facts
    $body[] = pageBreak();
    $body[] = h1('Module Reference');
    $metaRows = array_merge([
        ['Module', $title.($subtitle ? ' — '.$subtitle : '')],
        ['Platform','Spectranox Enterprise SOC / XDR'],
        ['Document Version', DOC_VERSION],
        ['Date', DOC_DATE],
        ['Classification','Confidential'],
    ], $m['meta']);
    $body[] = tableX(['Attribute','Value'], $metaRows, [2700, 6660]);
    $body[] = spacer();
    $body[] = text('This document is grounded in the verified source configuration of the deployed platform (routes, views, API handlers, module classes, database schema and RBAC). Behaviour that is partially implemented, optional, or not verifiable from source is labelled explicitly rather than assumed.', ['italic'=>true,'color'=>'595959']);

    // Contents
    $body[] = pageBreak();
    $body[] = h1('Contents');
    foreach ($SECTION_ORDER as $i => $s) $body[] = text(($i+1).'. '.$s, ['after'=>40]);

    // Sections
    foreach ($SECTION_ORDER as $i => $s) {
        $body[] = pageBreak();
        $body[] = h1(($i+1).'. '.$s);
        $items = $m['sections'][$s] ?? [['p','NOT VERIFIED — content not available for this section.']];
        $body = array_merge($body, render_items($items));
    }
    return $body;
}

// ─────────────── load module definitions ───────────────
$MODULES = [];
foreach (['modules_data_core.php','modules_data_detect.php','modules_data_ops.php','modules_data_admin.php'] as $f) {
    $part = require __DIR__ . '/' . $f;
    foreach ($part as $mod) $MODULES[] = $mod;
}

// ─────────────── generate ───────────────
$outDir = dirname(__DIR__) . '/modules';
if (!is_dir($outDir)) mkdir($outDir, 0755, true);

$index = [];
$n = 0;
foreach ($MODULES as $m) {
    $n++;
    $slug = preg_replace('/[^A-Za-z0-9]+/', '_', $m['name']);
    $fname = sprintf('%02d_Spectranox_%s.docx', $n, $slug);
    $path = $outDir . '/' . $fname;
    $body = build_module_doc($m, $SECTION_ORDER);
    $bytes = ooxml_write_docx(
        $path,
        $body,
        'Spectranox — '.$m['name'].' Module Guide',
        'Version '.DOC_VERSION.'  ·  '.DOC_DATE,
        'Spectranox Enterprise SOC / XDR'
    );
    $index[] = sprintf('%-44s %7s bytes  (%d blocks)', $fname, number_format($bytes), count($body));
}

echo "Generated ".count($MODULES)." module documents in $outDir:\n";
echo implode("\n", $index)."\n";
