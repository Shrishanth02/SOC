<?php
/**
 * ooxml_lib.php — reusable pure-PHP WordprocessingML (.docx) generator.
 * No external dependencies. Extracted from build_runbook.php (Phase 3).
 *
 * Public helpers: esc, run, p, text, h1, h2, h3, bullet, num, check, spacer,
 *                 pageBreak, tableX, ooxml_write_docx().
 * Content width for US Letter @ 1" margins = 9360 dxa (constant OOXML_CW).
 */
declare(strict_types=1);

const OOXML_CW = 9360;

function esc(string $s): string {
    return str_replace(['&','<','>','"',"'"], ['&amp;','&lt;','&gt;','&quot;','&#39;'], $s);
}
/** A single run. $o: bold,italic,color,sz(half-pt),font */
function run(string $text, array $o = []): string {
    $rpr = '';
    if (!empty($o['bold']))   $rpr .= '<w:b/>';
    if (!empty($o['italic'])) $rpr .= '<w:i/>';
    if (!empty($o['color']))  $rpr .= '<w:color w:val="'.$o['color'].'"/>';
    if (!empty($o['sz']))     $rpr .= '<w:sz w:val="'.$o['sz'].'"/><w:szCs w:val="'.$o['sz'].'"/>';
    if (!empty($o['font']))   $rpr .= '<w:rFonts w:ascii="'.$o['font'].'" w:hAnsi="'.$o['font'].'"/>';
    $r = $rpr ? '<w:rPr>'.$rpr.'</w:rPr>' : '';
    return '<w:r>'.$r.'<w:t xml:space="preserve">'.esc($text).'</w:t></w:r>';
}
/** Paragraph from raw run XML. $o: style, before, after, align, pageBreakBefore, shadeFill, numId, ilvl */
function p(string $runsXml, array $o = []): string {
    $ppr = '';
    if (!empty($o['pageBreakBefore'])) $ppr .= '<w:pageBreakBefore/>';
    if (!empty($o['style']))   $ppr .= '<w:pStyle w:val="'.$o['style'].'"/>';
    if (!empty($o['numId']))   $ppr .= '<w:numPr><w:ilvl w:val="'.($o['ilvl']??0).'"/><w:numId w:val="'.$o['numId'].'"/></w:numPr>';
    if (isset($o['shadeFill'])) $ppr .= '<w:shd w:val="clear" w:color="auto" w:fill="'.$o['shadeFill'].'"/>';
    $sp = '';
    if (isset($o['before'])||isset($o['after'])) $sp = '<w:spacing'.(isset($o['before'])?' w:before="'.$o['before'].'"':'').(isset($o['after'])?' w:after="'.$o['after'].'"':'').'/>';
    $ppr .= $sp;
    if (!empty($o['align']))   $ppr .= '<w:jc w:val="'.$o['align'].'"/>';
    $pprXml = $ppr ? '<w:pPr>'.$ppr.'</w:pPr>' : '';
    return '<w:p>'.$pprXml.$runsXml.'</w:p>';
}
function text(string $t, array $o = []): string { return p(run($t, $o), $o); }
function h1(string $t): string { return p(run($t), ['style'=>'Heading1']); }
function h2(string $t): string { return p(run($t), ['style'=>'Heading2']); }
function h3(string $t): string { return p(run($t), ['style'=>'Heading3']); }
function bullet(string $t, int $lvl = 0): string { return p(run($t), ['numId'=>1,'ilvl'=>$lvl]); }
function num(string $t): string { return p(run($t), ['numId'=>2]); }
function check(string $t): string { return p(run("\u{2610}  ".$t), ['numId'=>3]); }
function spacer(): string { return text(''); }
function pageBreak(): string { return p('', ['pageBreakBefore'=>true]); }

/**
 * Table. $headers=array of strings; $rows=array of array of strings|[text,opts];
 * $widths=array of dxa (sum=tableWidth). $headerFill hex.
 */
function tableX(array $headers, array $rows, array $widths, string $headerFill = '1F3864', string $headerColor = 'FFFFFF'): string {
    $total = array_sum($widths);
    $grid = '';
    foreach ($widths as $w) $grid .= '<w:gridCol w:w="'.$w.'"/>';
    $b = '<w:tblBorders>'.
         '<w:top w:val="single" w:sz="4" w:color="BFBFBF"/><w:left w:val="single" w:sz="4" w:color="BFBFBF"/>'.
         '<w:bottom w:val="single" w:sz="4" w:color="BFBFBF"/><w:right w:val="single" w:sz="4" w:color="BFBFBF"/>'.
         '<w:insideH w:val="single" w:sz="4" w:color="BFBFBF"/><w:insideV w:val="single" w:sz="4" w:color="BFBFBF"/></w:tblBorders>';
    $tbl = '<w:tbl><w:tblPr><w:tblW w:w="'.$total.'" w:type="dxa"/>'.$b.
           '<w:tblLook w:val="0420" w:firstRow="1" w:lastRow="0" w:firstColumn="0" w:lastColumn="0" w:noHBand="0" w:noVBand="1"/></w:tblPr>'.
           '<w:tblGrid>'.$grid.'</w:tblGrid>';
    // header row
    $cells = '';
    foreach ($headers as $i => $htxt) {
        $cells .= '<w:tc><w:tcPr><w:tcW w:w="'.$widths[$i].'" w:type="dxa"/>'.
                  '<w:shd w:val="clear" w:color="auto" w:fill="'.$headerFill.'"/>'.
                  '<w:tcMar><w:top w:w="60" w:type="dxa"/><w:bottom w:w="60" w:type="dxa"/><w:left w:w="100" w:type="dxa"/><w:right w:w="100" w:type="dxa"/></w:tcMar>'.
                  '<w:vAlign w:val="center"/></w:tcPr>'.
                  p(run($htxt, ['bold'=>true,'color'=>$headerColor]), []).'</w:tc>';
    }
    $tbl .= '<w:tr><w:trPr><w:tblHeader/></w:trPr>'.$cells.'</w:tr>';
    // body rows
    $alt = false;
    foreach ($rows as $row) {
        $cells = '';
        foreach ($row as $i => $cell) {
            $ctext = is_array($cell) ? $cell[0] : $cell;
            $copt  = is_array($cell) ? ($cell[1] ?? []) : [];
            $fill  = $copt['fill'] ?? ($alt ? 'F2F5FA' : 'FFFFFF');
            $cells .= '<w:tc><w:tcPr><w:tcW w:w="'.$widths[$i].'" w:type="dxa"/>'.
                      '<w:shd w:val="clear" w:color="auto" w:fill="'.$fill.'"/>'.
                      '<w:tcMar><w:top w:w="60" w:type="dxa"/><w:bottom w:w="60" w:type="dxa"/><w:left w:w="100" w:type="dxa"/><w:right w:w="100" w:type="dxa"/></w:tcMar>'.
                      '<w:vAlign w:val="center"/></w:tcPr>'.
                      p(run($ctext, $copt), []).'</w:tc>';
        }
        $tbl .= '<w:tr>'.$cells.'</w:tr>';
        $alt = !$alt;
    }
    $tbl .= '</w:tbl>';
    return $tbl;
}

/**
 * Assemble the OOXML parts, validate well-formedness, and write a .docx.
 * @param string $outPath  absolute path to write
 * @param array  $body     array of block XML strings (paragraphs/tables)
 * @param string $headerLeft  left header text
 * @param string $footerLeft  left footer text (e.g. version/date)
 * @param string $footerRight right footer text (before page number)
 * @return int bytes written
 */
function ooxml_write_docx(string $outPath, array $body, string $headerLeft, string $footerLeft, string $footerRight): int {
    $sectPr = '<w:sectPr>'.
      '<w:headerReference w:type="default" r:id="rIdHdr"/>'.
      '<w:footerReference w:type="default" r:id="rIdFtr"/>'.
      '<w:pgSz w:w="12240" w:h="15840"/>'.
      '<w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="720" w:footer="720" w:gutter="0"/>'.
      '<w:cols w:space="720"/></w:sectPr>';

    $documentXml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'.
      '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '.
      'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'.
      '<w:body>'.implode('', $body).$sectPr.'</w:body></w:document>';

    $stylesXml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'.
     '<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'.
     '<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr></w:rPrDefault>'.
     '<w:pPrDefault><w:pPr><w:spacing w:after="120" w:line="276" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults>'.
     '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>'.
     '<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/>'.
       '<w:pPr><w:keepNext/><w:spacing w:before="320" w:after="160"/><w:outlineLvl w:val="0"/>'.
       '<w:pBdr><w:bottom w:val="single" w:sz="6" w:space="2" w:color="2E75B6"/></w:pBdr></w:pPr>'.
       '<w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial"/><w:b/><w:color w:val="1F3864"/><w:sz w:val="34"/><w:szCs w:val="34"/></w:rPr></w:style>'.
     '<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/>'.
       '<w:pPr><w:keepNext/><w:spacing w:before="240" w:after="120"/><w:outlineLvl w:val="1"/></w:pPr>'.
       '<w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial"/><w:b/><w:color w:val="2E75B6"/><w:sz w:val="28"/><w:szCs w:val="28"/></w:rPr></w:style>'.
     '<w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/>'.
       '<w:pPr><w:keepNext/><w:spacing w:before="160" w:after="80"/><w:outlineLvl w:val="2"/></w:pPr>'.
       '<w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial"/><w:b/><w:color w:val="404040"/><w:sz w:val="24"/><w:szCs w:val="24"/></w:rPr></w:style>'.
     '</w:styles>';

    $numberingXml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'.
     '<w:numbering xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'.
     '<w:abstractNum w:abstractNumId="0"><w:multiLevelType w:val="hybridMultilevel"/>'.
       '<w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="bullet"/><w:lvlText w:val="\u{2022}"/><w:lvlJc w:val="left"/><w:pPr><w:ind w:left="720" w:hanging="360"/></w:pPr><w:rPr><w:rFonts w:ascii="Symbol" w:hAnsi="Symbol" w:hint="default"/></w:rPr></w:lvl>'.
       '<w:lvl w:ilvl="1"><w:start w:val="1"/><w:numFmt w:val="bullet"/><w:lvlText w:val="o"/><w:lvlJc w:val="left"/><w:pPr><w:ind w:left="1440" w:hanging="360"/></w:pPr><w:rPr><w:rFonts w:ascii="Courier New" w:hAnsi="Courier New" w:hint="default"/></w:rPr></w:lvl></w:abstractNum>'.
     '<w:abstractNum w:abstractNumId="1"><w:multiLevelType w:val="hybridMultilevel"/>'.
       '<w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="decimal"/><w:lvlText w:val="%1."/><w:lvlJc w:val="left"/><w:pPr><w:ind w:left="720" w:hanging="360"/></w:pPr></w:lvl></w:abstractNum>'.
     '<w:abstractNum w:abstractNumId="2"><w:multiLevelType w:val="hybridMultilevel"/>'.
       '<w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="bullet"/><w:lvlText w:val=""/><w:lvlJc w:val="left"/><w:pPr><w:ind w:left="600" w:hanging="360"/></w:pPr></w:lvl></w:abstractNum>'.
     '<w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num>'.
     '<w:num w:numId="2"><w:abstractNumId w:val="1"/></w:num>'.
     '<w:num w:numId="3"><w:abstractNumId w:val="2"/></w:num>'.
     '</w:numbering>';
    $numberingXml = str_replace('\u{2022}', "\xE2\x80\xA2", $numberingXml);

    $headerXml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'.
     '<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'.
     '<w:p><w:pPr><w:pBdr><w:bottom w:val="single" w:sz="4" w:space="1" w:color="BFBFBF"/></w:pBdr>'.
       '<w:tabs><w:tab w:val="right" w:pos="9360"/></w:tabs><w:spacing w:after="0"/></w:pPr>'.
       run($headerLeft, ['sz'=>16,'color'=>'808080']).
       '<w:r><w:rPr><w:sz w:val="16"/><w:color w:val="C00000"/></w:rPr><w:tab/><w:t xml:space="preserve">CONFIDENTIAL</w:t></w:r></w:p></w:hdr>';

    $footerXml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'.
     '<w:ftr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'.
     '<w:p><w:pPr><w:pBdr><w:top w:val="single" w:sz="4" w:space="1" w:color="BFBFBF"/></w:pBdr>'.
       '<w:tabs><w:tab w:val="center" w:pos="4680"/><w:tab w:val="right" w:pos="9360"/></w:tabs><w:spacing w:after="0"/></w:pPr>'.
       run($footerLeft, ['sz'=>16,'color'=>'808080']).
       '<w:r><w:rPr><w:sz w:val="16"/><w:color w:val="808080"/></w:rPr><w:tab/><w:t xml:space="preserve">'.esc($footerRight).'</w:t></w:r>'.
       '<w:r><w:rPr><w:sz w:val="16"/><w:color w:val="808080"/></w:rPr><w:tab/><w:t xml:space="preserve">Page </w:t></w:r>'.
       '<w:r><w:rPr><w:sz w:val="16"/><w:color w:val="808080"/></w:rPr><w:fldChar w:fldCharType="begin"/></w:r>'.
       '<w:r><w:rPr><w:sz w:val="16"/><w:color w:val="808080"/></w:rPr><w:instrText xml:space="preserve"> PAGE </w:instrText></w:r>'.
       '<w:r><w:rPr><w:sz w:val="16"/><w:color w:val="808080"/></w:rPr><w:fldChar w:fldCharType="end"/></w:r></w:p></w:ftr>';

    $contentTypes = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'.
     '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'.
     '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'.
     '<Default Extension="xml" ContentType="application/xml"/>'.
     '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'.
     '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'.
     '<Override PartName="/word/numbering.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml"/>'.
     '<Override PartName="/word/header1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"/>'.
     '<Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>'.
     '</Types>';

    $rootRels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'.
     '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'.
     '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'.
     '</Relationships>';

    $docRels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'.
     '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'.
     '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'.
     '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering" Target="numbering.xml"/>'.
     '<Relationship Id="rIdHdr" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/header" Target="header1.xml"/>'.
     '<Relationship Id="rIdFtr" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footer1.xml"/>'.
     '</Relationships>';

    foreach (['document'=>$documentXml,'styles'=>$stylesXml,'numbering'=>$numberingXml,'header'=>$headerXml,'footer'=>$footerXml] as $nm=>$xml) {
        $d = new DOMDocument();
        if (!@$d->loadXML($xml)) { fwrite(STDERR, "XML INVALID: $nm in $outPath\n"); exit(1); }
    }

    @unlink($outPath);
    $zip = new ZipArchive();
    if ($zip->open($outPath, ZipArchive::CREATE) !== true) { fwrite(STDERR, "cannot create zip: $outPath\n"); exit(1); }
    $zip->addFromString('[Content_Types].xml', $contentTypes);
    $zip->addFromString('_rels/.rels', $rootRels);
    $zip->addFromString('word/document.xml', $documentXml);
    $zip->addFromString('word/styles.xml', $stylesXml);
    $zip->addFromString('word/numbering.xml', $numberingXml);
    $zip->addFromString('word/header1.xml', $headerXml);
    $zip->addFromString('word/footer1.xml', $footerXml);
    $zip->addFromString('word/_rels/document.xml.rels', $docRels);
    $zip->close();
    return (int)filesize($outPath);
}
