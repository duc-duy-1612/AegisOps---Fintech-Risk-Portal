import type {
  Account,
  ForensicSuiteOutput,
  FraudAlert,
} from '@/domain/types';
import { humanizeVietnameseText } from './human-labels';

interface ZipEntryInput {
  name: string;
  data: Uint8Array;
}

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

const computeCrc32 = (bytes: Uint8Array): number => {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ bytes[i]!) & 0xff]! ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
};

const utf8Encode = (text: string): Uint8Array => new TextEncoder().encode(text);

/**
 * Pure TypeScript PKZIP (Stored / Method 0) archive builder for OOXML .xlsx files.
 * Zero external dependencies — works identically in Browser & Node.js.
 */
const buildZipArchive = (entries: ZipEntryInput[]): Uint8Array => {
  const localParts: Uint8Array[] = [];
  const centralParts: Uint8Array[] = [];
  let offset = 0;

  // Fixed valid DOS timestamp: 2026-12-03 00:00:00
  const dosTime = 0;
  const dosDate = ((2026 - 1980) << 9) | (12 << 5) | 3;

  for (const entry of entries) {
    const nameBytes = utf8Encode(entry.name);
    const dataBytes = entry.data;
    const crc = computeCrc32(dataBytes);
    const size = dataBytes.length;

    // Local File Header (30 bytes + filename)
    const localHeader = new Uint8Array(30 + nameBytes.length);
    const lv = new DataView(localHeader.buffer);
    lv.setUint32(0, 0x04034b50, true); // Local file header signature
    lv.setUint16(4, 20, true); // Version needed to extract (2.0)
    lv.setUint16(6, 0x0800, true); // UTF-8 filename flag
    lv.setUint16(8, 0, true); // Compression method: 0 (Stored)
    lv.setUint16(10, dosTime, true);
    lv.setUint16(12, dosDate, true);
    lv.setUint32(14, crc, true);
    lv.setUint32(18, size, true);
    lv.setUint32(22, size, true);
    lv.setUint16(26, nameBytes.length, true);
    lv.setUint16(28, 0, true); // Extra field length
    localHeader.set(nameBytes, 30);

    localParts.push(localHeader, dataBytes);

    // Central Directory Header (46 bytes + filename)
    const centralHeader = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(centralHeader.buffer);
    cv.setUint32(0, 0x02014b50, true); // Central directory signature
    cv.setUint16(4, 20, true); // Version made by
    cv.setUint16(6, 20, true); // Version needed
    cv.setUint16(8, 0x0800, true); // UTF-8 flag
    cv.setUint16(10, 0, true); // Compression: Stored
    cv.setUint16(12, dosTime, true);
    cv.setUint16(14, dosDate, true);
    cv.setUint32(16, crc, true);
    cv.setUint32(20, size, true);
    cv.setUint32(24, size, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint16(30, 0, true); // Extra len
    cv.setUint16(32, 0, true); // Comment len
    cv.setUint16(34, 0, true); // Disk number start
    cv.setUint16(36, 0, true); // Internal file attributes
    cv.setUint32(38, 0, true); // External file attributes
    cv.setUint32(42, offset, true); // Relative offset of local header
    centralHeader.set(nameBytes, 46);

    centralParts.push(centralHeader);
    offset += localHeader.length + dataBytes.length;
  }

  const centralSize = centralParts.reduce((sum, p) => sum + p.length, 0);
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true); // End of central directory signature
  ev.setUint16(4, 0, true); // Disk number
  ev.setUint16(6, 0, true); // Central directory start disk
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, centralSize, true);
  ev.setUint32(16, offset, true);
  ev.setUint16(20, 0, true); // Comment length

  const totalSize = offset + centralSize + eocd.length;
  const output = new Uint8Array(totalSize);
  let cursor = 0;
  for (const part of localParts) {
    output.set(part, cursor);
    cursor += part.length;
  }
  for (const part of centralParts) {
    output.set(part, cursor);
    cursor += part.length;
  }
  output.set(eocd, cursor);
  return output;
};

const escapeXml = (raw: string): string => {
  // Strip illegal XML 1.0 control characters and escape entities
  const cleaned = raw.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, '');
  return cleaned
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
};

/** Neutralizes spreadsheet formula injection for untrusted user text cells. */
const safeCellText = (raw: string): string => {
  const trimmed = raw.trim();
  if (/^[=+\-@\t\r]/.test(trimmed)) {
    return `'${trimmed}`;
  }
  return trimmed;
};

const colLetter = (colIdxZeroBased: number): string => {
  let n = colIdxZeroBased + 1;
  let result = '';
  while (n > 0) {
    const rem = (n - 1) % 26;
    result = String.fromCharCode(65 + rem) + result;
    n = Math.floor((n - 1) / 26);
  }
  return result;
};

const textCell = (ref: string, value: string, styleIdx: number): string =>
  `<c r="${ref}" s="${styleIdx}" t="inlineStr"><is><t xml:space="preserve">${escapeXml(
    safeCellText(value)
  )}</t></is></c>`;

const numberCell = (ref: string, value: number, styleIdx: number): string =>
  `<c r="${ref}" s="${styleIdx}"><v>${Number.isFinite(value) ? value : 0}</v></c>`;

const SCENARIO_LABEL_VI: Record<FraudAlert['scenarioCode'], string> = {
  MULTIMODAL_APP_FRAUD: 'Lừa đảo giả danh',
  CYBER_ATO_MULE: 'Chiếm đoạt tài khoản',
  BUSINESS_LOGIC_RACE: 'Tấn công lỗi thanh toán',
  SMART_FALSE_POSITIVE: 'Tránh khóa oan',
  CUSTOM_SANDBOX: 'Hồ sơ tự tạo',
};

const STATUS_LABEL_VI: Record<FraudAlert['status'], string> = {
  OPEN: 'Chờ xử lý',
  INVESTIGATING: 'Đang điều tra',
  MITIGATED: 'Đã bật Lá chắn',
  DISMISSED_SAFE: 'An toàn (Hợp lệ)',
};

const CLASSIFICATION_LABEL_VI: Record<string, string> = {
  CONFIRMED_APP_SCAM: 'Lừa đảo thao túng tâm lý',
  CONFIRMED_ATO_MULE: 'Chiếm đoạt tài khoản & tẩu tán tiền',
  CONFIRMED_LOGIC_ABUSE: 'Trục lợi gửi lệnh dồn dập',
  FALSE_POSITIVE_SAFE: 'Giao dịch an toàn (Không khóa oan)',
};

const formatDateVi = (iso: string): string => {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${pad(d.getDate())}/${pad(d.getMonth() + 1)}/${d.getFullYear()} ${pad(
    d.getHours()
  )}:${pad(d.getMinutes())}`;
};

/**
 * Style indices in xl/styles.xml:
 *  0: Default
 *  1: Title Banner (Merged Navy #0F172A, White Bold 14pt, Center)
 *  2: Subtitle Banner (Merged Soft Slate #EEF2FF, Slate Italic 10pt, Center)
 *  3: Table Header (Royal Navy #1E3A8A, White Bold 10.5pt, Center, Wrap, Border)
 *  4: Data Left Even (White #FFFFFF, Dark #0F172A, Left, Wrap, Border)
 *  5: Data Center Even (White #FFFFFF, Dark #0F172A, Center, Wrap, Border)
 *  6: Data Left Odd (Zebra #F8FAFC, Dark #0F172A, Left, Wrap, Border)
 *  7: Data Center Odd (Zebra #F8FAFC, Dark #0F172A, Center, Wrap, Border)
 *  8: Risk High / Critical (Soft Red #FEE2E2, Bold Red #991B1B, Center, Wrap, Border)
 *  9: Risk Medium / Pending (Soft Amber #FEF3C7, Bold Amber #92400E, Center, Wrap, Border)
 * 10: Safe / Mitigated (Soft Green #DCFCE7, Bold Green #166534, Center, Wrap, Border)
 * 11: Summary Row Left (Slate #E2E8F0, Bold #0F172A, Left, Border)
 * 12: Summary Row Center Num (Slate #E2E8F0, Bold #0F172A, Center, 0.0 format, Border)
 * 13: Bold ID Cell Even (White #FFFFFF, Bold Navy #1E3A8A, Center, Border)
 * 14: Bold ID Cell Odd (Zebra #F8FAFC, Bold Navy #1E3A8A, Center, Border)
 */
const buildStylesXml = (): string => `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <numFmts count="1">
    <numFmt numFmtId="164" formatCode="0.0"/>
  </numFmts>
  <fonts count="8">
    <font><sz val="10"/><color rgb="FF0F172A"/><name val="Calibri"/></font>
    <font><b/><sz val="14"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>
    <font><i/><sz val="10"/><color rgb="FF334155"/><name val="Calibri"/></font>
    <font><b/><sz val="10.5"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FF991B1B"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FF92400E"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FF166534"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FF1E3A8A"/><name val="Calibri"/></font>
  </fonts>
  <fills count="10">
    <fill><patternFill patternType="none"/></fill>
    <fill><patternFill patternType="gray125"/></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FF0F172A"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFEEF2FF"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FF1E3A8A"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFFFFFFF"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFF8FAFC"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFFEE2E2"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFFEF3C7"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFDCFCE7"/><bgColor indexed="64"/></patternFill></fill>
  </fills>
  <borders count="3">
    <border><left/><right/><top/><bottom/><diagonal/></border>
    <border>
      <left style="thin"><color rgb="FFCBD5E1"/></left>
      <right style="thin"><color rgb="FFCBD5E1"/></right>
      <top style="thin"><color rgb="FFCBD5E1"/></top>
      <bottom style="thin"><color rgb="FFCBD5E1"/></bottom>
      <diagonal/>
    </border>
    <border>
      <left style="thin"><color rgb="FF94A3B8"/></left>
      <right style="thin"><color rgb="FF94A3B8"/></right>
      <top style="medium"><color rgb="FF1E3A8A"/></top>
      <bottom style="medium"><color rgb="FF1E3A8A"/></bottom>
      <diagonal/>
    </border>
  </borders>
  <cellStyleXfs count="1">
    <xf numFmtId="0" fontId="0" fillId="0" borderId="0"/>
  </cellStyleXfs>
  <cellXfs count="15">
    <xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>
    <xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="2" fillId="3" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="3" fillId="4" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="0" fillId="5" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="0" fillId="5" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="0" fillId="6" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="0" fillId="6" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="4" fillId="7" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="5" fillId="8" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="6" fillId="9" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="7" fillId="3" borderId="2" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="164" fontId="7" fillId="3" borderId="2" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="7" fillId="5" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="7" fillId="6" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
  </cellXfs>
  <cellStyles count="1">
    <cellStyle name="Normal" xfId="0" builtinId="0"/>
  </cellStyles>
</styleSheet>`;

export interface ExcelExportMetadata {
  blockedAndRecoveredVnd?: number;
  activeShieldCount?: number;
  exportedAtIso?: string;
}

/**
 * Generates a cleanly formatted, multi-sheet OOXML .xlsx workbook ready for
 * Microsoft Excel (all Windows/macOS locales, including Vietnamese `;` systems),
 * Google Sheets, and LibreOffice Calc.
 */
export const exportCasesToXlsxBytes = (
  alerts: FraudAlert[],
  accounts: Account[],
  forensicsMap: Record<string, ForensicSuiteOutput>,
  meta: ExcelExportMetadata = {}
): Uint8Array => {
  const exportedAt = formatDateVi(meta.exportedAtIso ?? new Date().toISOString());

  const headers = [
    { label: 'STT', width: 6 },
    { label: 'Mã vụ việc', width: 16 },
    { label: 'Tên vụ việc & Nội dung tóm tắt', width: 46 },
    { label: 'Nhóm tình huống', width: 24 },
    { label: 'Điểm rủi ro (/100)', width: 15 },
    { label: 'Kết luận đánh giá', width: 30 },
    { label: 'Trạng thái xử lý', width: 20 },
    { label: 'Số tài khoản nhận', width: 20 },
    { label: 'Chủ tài khoản nhận', width: 30 },
    { label: 'Độ lệch / Chia nhỏ', width: 22 },
    { label: 'Thời gian ghi nhận', width: 20 },
  ];

  const colXml = headers
    .map(
      (h, idx) =>
        `<col min="${idx + 1}" max="${idx + 1}" width="${h.width}" customWidth="1"/>`
    )
    .join('');

  const sheet1Rows: string[] = [];

  // Row 1: Title Banner (Merged A1:K1)
  const titleCells = headers
    .map((_, idx) => textCell(`${colLetter(idx)}1`, idx === 0 ? 'BÁO CÁO GIÁM SÁT RỦI RO & PHÒNG CHỐNG LỪA ĐẢO — AEGISOPS' : '', 1))
    .join('');
  sheet1Rows.push(`<row r="1" ht="34" customHeight="1">${titleCells}</row>`);

  // Row 2: Subtitle Metadata (Merged A2:K2)
  const subText = `Ngày xuất: ${exportedAt}   •   Tổng số hồ sơ: ${alerts.length}   •   Bản mô phỏng dự thi MoMo Tech Contest`;
  const subCells = headers
    .map((_, idx) => textCell(`${colLetter(idx)}2`, idx === 0 ? subText : '', 2))
    .join('');
  sheet1Rows.push(`<row r="2" ht="22" customHeight="1">${subCells}</row>`);

  // Row 3: Spacer
  sheet1Rows.push(`<row r="3" ht="8" customHeight="1"/>`);

  // Row 4: Table Headers
  const headerCells = headers
    .map((h, idx) => textCell(`${colLetter(idx)}4`, h.label, 3))
    .join('');
  sheet1Rows.push(`<row r="4" ht="30" customHeight="1">${headerCells}</row>`);

  let highRiskCount = 0;
  let safeCount = 0;
  let mitigatedCount = 0;
  let pendingCount = 0;
  let scoreSum = 0;

  alerts.forEach((a, index) => {
    const rowNum = 5 + index;
    const isOdd = index % 2 === 1;
    const leftStyle = isOdd ? 6 : 4;
    const centerStyle = isOdd ? 7 : 5;
    const idStyle = isOdd ? 14 : 13;

    const f = forensicsMap[a.id];
    const score = f?.deterministicRiskScore ?? a.deterministicRiskScore;
    scoreSum += score;
    if (score >= 80) highRiskCount += 1;
    if (score < 30) safeCount += 1;
    if (a.status === 'MITIGATED') mitigatedCount += 1;
    if (a.status === 'OPEN' || a.status === 'INVESTIGATING') pendingCount += 1;

    const riskStyle = score >= 80 ? 8 : score >= 30 ? 9 : 10;
    const statusStyle =
      a.status === 'MITIGATED' || a.status === 'DISMISSED_SAFE' ? 10 : 9;

    const targetAcc = accounts.find((acc) => acc.id === a.targetRecipientAccountId);
    const cleanTitle = humanizeVietnameseText(a.title, accounts);
    const cleanSubtitle = humanizeVietnameseText(a.subtitle, accounts);
    const combinedDesc = cleanSubtitle ? `${cleanTitle}\n(${cleanSubtitle})` : cleanTitle;
    const scenarioVi = SCENARIO_LABEL_VI[a.scenarioCode] ?? a.scenarioCode;
    const classificationVi =
      CLASSIFICATION_LABEL_VI[f?.fallbackReport.classification ?? ''] ??
      (score < 30 ? 'Giao dịch an toàn' : 'Cần chuyên viên rà soát');
    const statusVi = STATUS_LABEL_VI[a.status] ?? a.status;
    const targetAccNum = targetAcc?.accountNumber ?? a.targetRecipientAccountId;
    const targetOwner = targetAcc
      ? humanizeVietnameseText(targetAcc.ownerName, accounts)
      : a.targetRecipientAccountId;

    const zDev = f?.quantitativeMetrics.zScoreDeviation ?? 0;
    const smurf = f?.quantitativeMetrics.smurfingEntropyIndex ?? 0;
    const metricLabel = `Lệch ${zDev >= 0 ? `+${zDev}` : zDev}σ • Chia nhỏ ${smurf}`;

    // Auto-estimate comfortable row height so wrapped Vietnamese text is never clipped
    const estimatedLines = Math.max(
      Math.ceil(cleanTitle.length / 40) + (cleanSubtitle ? Math.ceil(cleanSubtitle.length / 42) : 0),
      Math.ceil(targetOwner.length / 26),
      2
    );
    const rowHeight = Math.min(84, Math.max(32, estimatedLines * 15 + 10));

    const rowCells = [
      numberCell(`A${rowNum}`, index + 1, centerStyle),
      textCell(`B${rowNum}`, a.id, idStyle),
      textCell(`C${rowNum}`, combinedDesc, leftStyle),
      textCell(`D${rowNum}`, scenarioVi, centerStyle),
      numberCell(`E${rowNum}`, score, riskStyle),
      textCell(`F${rowNum}`, classificationVi, riskStyle),
      textCell(`G${rowNum}`, statusVi, statusStyle),
      textCell(`H${rowNum}`, targetAccNum, centerStyle),
      textCell(`I${rowNum}`, targetOwner, leftStyle),
      textCell(`J${rowNum}`, metricLabel, centerStyle),
      textCell(`K${rowNum}`, formatDateVi(a.createdAt), centerStyle),
    ].join('');

    sheet1Rows.push(`<row r="${rowNum}" ht="${rowHeight}" customHeight="1">${rowCells}</row>`);
  });

  const lastDataRow = Math.max(4, 4 + alerts.length);
  const summaryRowNum = lastDataRow + 1;
  const avgScore = alerts.length > 0 ? Number((scoreSum / alerts.length).toFixed(1)) : 0;

  const summaryCells = [
    textCell(
      `A${summaryRowNum}`,
      `TỔNG KẾT: ${alerts.length} vụ việc (${highRiskCount} rủi ro cao • ${safeCount} an toàn • ${mitigatedCount} đã bật lá chắn)`,
      11
    ),
    textCell(`B${summaryRowNum}`, '', 11),
    textCell(`C${summaryRowNum}`, '', 11),
    textCell(`D${summaryRowNum}`, '', 11),
    numberCell(`E${summaryRowNum}`, avgScore, 12),
    textCell(
      `F${summaryRowNum}`,
      `Điểm rủi ro trung bình: ${avgScore}/100  •  Đang chờ xử lý: ${pendingCount} vụ`,
      11
    ),
    textCell(`G${summaryRowNum}`, '', 11),
    textCell(`H${summaryRowNum}`, '', 11),
    textCell(`I${summaryRowNum}`, '', 11),
    textCell(`J${summaryRowNum}`, '', 11),
    textCell(`K${summaryRowNum}`, '', 11),
  ].join('');
  sheet1Rows.push(`<row r="${summaryRowNum}" ht="28" customHeight="1">${summaryCells}</row>`);

  const sheet1Xml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetPr><pageSetUpPr fitToPage="1"/></sheetPr>
  <sheetViews>
    <sheetView tabSelected="1" workbookViewId="0">
      <pane ySplit="4" topLeftCell="A5" activePane="bottomLeft" state="frozen"/>
    </sheetView>
  </sheetViews>
  <sheetFormatPr defaultRowHeight="22"/>
  <cols>${colXml}</cols>
  <sheetData>${sheet1Rows.join('')}</sheetData>
  <autoFilter ref="A4:K${lastDataRow}"/>
  <mergeCells count="4">
    <mergeCell ref="A1:K1"/>
    <mergeCell ref="A2:K2"/>
    <mergeCell ref="A${summaryRowNum}:D${summaryRowNum}"/>
    <mergeCell ref="F${summaryRowNum}:K${summaryRowNum}"/>
  </mergeCells>
  <pageMargins left="0.4" right="0.4" top="0.5" bottom="0.5" header="0.3" footer="0.3"/>
  <pageSetup orientation="landscape" fitToWidth="1" fitToHeight="0"/>
</worksheet>`;

  // Sheet 2: Executive KPI Summary
  const kpiEntries: [string, string, string][] = [
    ['Tổng số hồ sơ vụ việc', `${alerts.length} vụ`, 'Tổng số cảnh báo đang được giám sát trong phiên'],
    ['Số vụ rủi ro cao (≥ 80/100)', `${highRiskCount} vụ`, 'Ưu tiên kiểm tra và kích hoạt lá chắn chặn'],
    ['Số vụ an toàn / Tránh khóa oan', `${safeCount} vụ`, 'Giao dịch hợp lệ của chính chủ không bị khóa nhầm'],
    ['Số vụ đã bật Lá chắn bảo vệ', `${mitigatedCount} vụ`, 'Đã phong tỏa tài khoản nhận nghi vấn trên Ví MoMo'],
    ['Số vụ đang chờ xử lý', `${pendingCount} vụ`, 'Cần chuyên viên chạy AI Điều tra và duyệt phương án'],
    ['Điểm rủi ro trung bình', `${avgScore} / 100`, 'Tính trên toàn bộ danh sách hồ sơ xuất báo cáo'],
    [
      'Số lá chắn Ví đang hoạt động',
      `${meta.activeShieldCount ?? 0} lá chắn`,
      'Số quy tắc chặn chuyển tiền đang bật trên Ví mô phỏng',
    ],
    [
      'Tổng tiền đã chặn & thu hồi',
      `${(meta.blockedAndRecoveredVnd ?? 0).toLocaleString('vi-VN')} ₫`,
      'Tổng giá trị giao dịch đã ngăn chặn hoặc hoàn trả nạn nhân',
    ],
  ];

  const sheet2Rows: string[] = [
    `<row r="1" ht="32" customHeight="1">${textCell('A1', 'TỔNG QUAN CHỈ SỐ VẬN HÀNH — AEGISOPS', 1)}${textCell('B1', '', 1)}${textCell('C1', '', 1)}</row>`,
    `<row r="2" ht="22" customHeight="1">${textCell('A2', `Xuất lúc: ${exportedAt}`, 2)}${textCell('B2', '', 2)}${textCell('C2', '', 2)}</row>`,
    `<row r="3" ht="8" customHeight="1"/>`,
    `<row r="4" ht="28" customHeight="1">${textCell('A4', 'Chỉ số Vận hành', 3)}${textCell('B4', 'Giá trị', 3)}${textCell('C4', 'Diễn giải', 3)}</row>`,
  ];

  kpiEntries.forEach(([label, val, note], idx) => {
    const r = 5 + idx;
    const isOdd = idx % 2 === 1;
    sheet2Rows.push(
      `<row r="${r}" ht="26" customHeight="1">${textCell(`A${r}`, label, isOdd ? 6 : 4)}${textCell(`B${r}`, val, isOdd ? 14 : 13)}${textCell(`C${r}`, note, isOdd ? 6 : 4)}</row>`
    );
  });

  const sheet2Xml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetPr><pageSetUpPr fitToPage="1"/></sheetPr>
  <sheetViews>
    <sheetView workbookViewId="0"/>
  </sheetViews>
  <sheetFormatPr defaultRowHeight="22"/>
  <cols>
    <col min="1" max="1" width="34" customWidth="1"/>
    <col min="2" max="2" width="24" customWidth="1"/>
    <col min="3" max="3" width="54" customWidth="1"/>
  </cols>
  <sheetData>${sheet2Rows.join('')}</sheetData>
  <mergeCells count="2">
    <mergeCell ref="A1:C1"/>
    <mergeCell ref="A2:C2"/>
  </mergeCells>
  <pageMargins left="0.5" right="0.5" top="0.5" bottom="0.5" header="0.3" footer="0.3"/>
  <pageSetup orientation="landscape" fitToWidth="1" fitToHeight="0"/>
</worksheet>`;

  const contentTypesXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>`;

  const rootRelsXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>`;

  const workbookXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Danh sách Vụ việc" sheetId="1" r:id="rId1"/>
    <sheet name="Tổng quan KPI" sheetId="2" r:id="rId2"/>
  </sheets>
</workbook>`;

  const workbookRelsXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>`;

  return buildZipArchive([
    { name: '[Content_Types].xml', data: utf8Encode(contentTypesXml) },
    { name: '_rels/.rels', data: utf8Encode(rootRelsXml) },
    { name: 'xl/workbook.xml', data: utf8Encode(workbookXml) },
    { name: 'xl/_rels/workbook.xml.rels', data: utf8Encode(workbookRelsXml) },
    { name: 'xl/styles.xml', data: utf8Encode(buildStylesXml()) },
    { name: 'xl/worksheets/sheet1.xml', data: utf8Encode(sheet1Xml) },
    { name: 'xl/worksheets/sheet2.xml', data: utf8Encode(sheet2Xml) },
  ]);
};

export interface SampleExcelCaseRow {
  customTitle: string;
  senderName: string;
  senderAccountNumber: string;
  amountVnd: number;
  splitTxCount: number;
  channelVi: string;
  recipientAccountNumber: string;
  recipientOwnerName: string;
  recipientTypeVi: string;
  inCallCoercionVi: 'Có' | 'Không';
  securitySignalVi: string;
  crossVictimFanInCount: number;
  rawTranscript: string;
}

export const DEFAULT_SAMPLE_EXCEL_ROWS: SampleExcelCaseRow[] = [
  {
    customTitle: '[Mẫu] Giả danh Shipper gửi link hoàn tiền 14.5 triệu',
    senderName: 'Trần Minh Thư',
    senderAccountNumber: '0915222333',
    amountVnd: 14_500_000,
    splitTxCount: 1,
    channelVi: 'VietQR',
    recipientAccountNumber: '1903777666555',
    recipientOwnerName: 'LE VAN TUNG',
    recipientTypeVi: 'Nghi lừa đảo (TK mới)',
    inCallCoercionVi: 'Có',
    securitySignalVi: 'Máy giả lập nghi vấn',
    crossVictimFanInCount: 2,
    rawTranscript:
      'Shipper giao hàng gọi điện kéo dài 18 phút yêu cầu bấm link hoàn tiền hội viên và chuyển gấp 14.500.000 đ vào STK 1903777666555.',
  },
  {
    customTitle: '[Mẫu] Chiếm đoạt tài khoản & chia nhỏ 36 triệu qua 3 lệnh',
    senderName: 'Võ Thành Đạt',
    senderAccountNumber: '0987666111',
    amountVnd: 36_000_000,
    splitTxCount: 3,
    channelVi: 'Ví MoMo',
    recipientAccountNumber: '1903111222333',
    recipientOwnerName: 'PHAM VAN DUNG',
    recipientTypeVi: 'Nghi lừa đảo (TK mới)',
    inCallCoercionVi: 'Không',
    securitySignalVi: 'Máy giả lập • Đổi MK phiên vẫn sống',
    crossVictimFanInCount: 1,
    rawTranscript:
      'Phát hiện phiên đăng nhập vẫn tồn tại sau khi khách đổi mật khẩu trên máy giả lập và chia nhỏ 3 lệnh 12 triệu liên tiếp.',
  },
  {
    customTitle: '[Mẫu] Đóng học phí Đại học Quốc gia TP.HCM (An toàn)',
    senderName: 'Nguyễn Hải Đăng',
    senderAccountNumber: '0903444555',
    amountVnd: 22_000_000,
    splitTxCount: 1,
    channelVi: 'VietQR',
    recipientAccountNumber: '1188999000888',
    recipientOwnerName: 'DAI HOC QUOC GIA TPHCM',
    recipientTypeVi: 'Đơn vị uy tín (Bệnh viện/Trường)',
    inCallCoercionVi: 'Không',
    securitySignalVi: 'Thiết bị chính chủ an toàn',
    crossVictimFanInCount: 0,
    rawTranscript:
      'Đóng học phí học kỳ 2 năm 2026 qua cổng VietQR chính thức của nhà trường trên điện thoại quen thuộc.',
  },
];

/**
 * Generates a beautifully formatted OOXML .xlsx template workbook matching the
 * exact visual layout of the exported risk report, with Sheet 1 for case entry
 * and Sheet 2 explaining every column in plain Vietnamese.
 */
export const exportSampleTemplateXlsxBytes = (
  rows: SampleExcelCaseRow[] = DEFAULT_SAMPLE_EXCEL_ROWS,
  titleBannerVi = 'BIỂU MẪU NHẬP HÀNG LOẠT HỒ SƠ KIỂM THỬ — AEGISOPS'
): Uint8Array => {
  const headers = [
    { label: 'Tiêu đề vụ việc', width: 38 },
    { label: 'Tên người chuyển', width: 20 },
    { label: 'SĐT / TK người chuyển', width: 18 },
    { label: 'Số tiền chuyển (VNĐ)', width: 18 },
    { label: 'Số lệnh chia nhỏ', width: 14 },
    { label: 'Kênh giao dịch', width: 16 },
    { label: 'Số TK người nhận', width: 20 },
    { label: 'Tên chủ TK nhận', width: 24 },
    { label: 'Loại TK nhận', width: 26 },
    { label: 'Đang nghe cuộc gọi lạ', width: 16 },
    { label: 'Dấu hiệu thiết bị / Phiên lạ', width: 28 },
    { label: 'Số nạn nhân liên quan', width: 16 },
    { label: 'Nội dung tin nhắn / Bằng chứng mô tả', width: 44 },
  ];

  const colXml = headers
    .map(
      (h, idx) =>
        `<col min="${idx + 1}" max="${idx + 1}" width="${h.width}" customWidth="1"/>`
    )
    .join('');

  const lastCol = colLetter(headers.length - 1);
  const sheet1Rows: string[] = [];

  // Row 1: Title Banner
  sheet1Rows.push(
    `<row r="1" ht="34" customHeight="1">${headers
      .map((_, idx) => textCell(`${colLetter(idx)}1`, idx === 0 ? titleBannerVi : '', 1))
      .join('')}</row>`
  );

  // Row 2: Subtitle Instruction
  const subText =
    'Chỉnh sửa hoặc thêm dòng mới từ Dòng 5 trở xuống (tối đa 15 hồ sơ/lần) • Lưu file .xlsx rồi tải lên nút "Nhập Excel / CSV" trên trang Tổng quan';
  sheet1Rows.push(
    `<row r="2" ht="22" customHeight="1">${headers
      .map((_, idx) => textCell(`${colLetter(idx)}2`, idx === 0 ? subText : '', 2))
      .join('')}</row>`
  );

  // Row 3: Spacer
  sheet1Rows.push(`<row r="3" ht="8" customHeight="1"/>`);

  // Row 4: Table Headers
  sheet1Rows.push(
    `<row r="4" ht="30" customHeight="1">${headers
      .map((h, idx) => textCell(`${colLetter(idx)}4`, h.label, 3))
      .join('')}</row>`
  );

  rows.forEach((row, index) => {
    const r = 5 + index;
    const isOdd = index % 2 === 1;
    const leftStyle = isOdd ? 6 : 4;
    const centerStyle = isOdd ? 7 : 5;
    const isSafe = /uy tín|bệnh viện|trường|an toàn/i.test(row.recipientTypeVi);
    const typeStyle = isSafe ? 10 : 8;
    const callStyle = row.inCallCoercionVi === 'Có' ? 8 : centerStyle;
    const signalStyle = isSafe ? 10 : 9;

    const estLines = Math.max(
      Math.ceil(row.customTitle.length / 32),
      Math.ceil(row.rawTranscript.length / 38),
      2
    );
    const ht = Math.min(82, Math.max(32, estLines * 15 + 10));

    const cells = [
      textCell(`A${r}`, row.customTitle, leftStyle),
      textCell(`B${r}`, row.senderName, leftStyle),
      textCell(`C${r}`, row.senderAccountNumber, centerStyle),
      numberCell(`D${r}`, row.amountVnd, isOdd ? 14 : 13),
      numberCell(`E${r}`, row.splitTxCount, centerStyle),
      textCell(`F${r}`, row.channelVi, centerStyle),
      textCell(`G${r}`, row.recipientAccountNumber, centerStyle),
      textCell(`H${r}`, row.recipientOwnerName, leftStyle),
      textCell(`I${r}`, row.recipientTypeVi, typeStyle),
      textCell(`J${r}`, row.inCallCoercionVi, callStyle),
      textCell(`K${r}`, row.securitySignalVi, signalStyle),
      numberCell(`L${r}`, row.crossVictimFanInCount, centerStyle),
      textCell(`M${r}`, row.rawTranscript, leftStyle),
    ].join('');

    sheet1Rows.push(`<row r="${r}" ht="${ht}" customHeight="1">${cells}</row>`);
  });

  const lastDataRow = Math.max(4, 4 + rows.length);

  const sheet1Xml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetPr><pageSetUpPr fitToPage="1"/></sheetPr>
  <sheetViews>
    <sheetView tabSelected="1" workbookViewId="0">
      <pane ySplit="4" topLeftCell="A5" activePane="bottomLeft" state="frozen"/>
    </sheetView>
  </sheetViews>
  <sheetFormatPr defaultRowHeight="22"/>
  <cols>${colXml}</cols>
  <sheetData>${sheet1Rows.join('')}</sheetData>
  <autoFilter ref="A4:${lastCol}${lastDataRow}"/>
  <mergeCells count="2">
    <mergeCell ref="A1:${lastCol}1"/>
    <mergeCell ref="A2:${lastCol}2"/>
  </mergeCells>
  <pageMargins left="0.35" right="0.35" top="0.45" bottom="0.45" header="0.3" footer="0.3"/>
  <pageSetup orientation="landscape" fitToWidth="1" fitToHeight="0"/>
</worksheet>`;

  const guideEntries: [string, string, string][] = [
    ['Tiêu đề vụ việc', 'Bắt buộc', 'Tên ngắn gọn mô tả tình huống (VD: Giả danh Công an chuyển 20 triệu)'],
    ['Tên người chuyển', 'Nên nhập', 'Tên giả lập của khách hàng chuyển tiền (không dùng thông tin thật)'],
    ['SĐT / TK người chuyển', 'Nên nhập', 'Số điện thoại hoặc số ví giả lập (VD: 0915222333)'],
    ['Số tiền chuyển (VNĐ)', 'Bắt buộc', 'Nhập số nguyên không dấu phẩy (VD: 14500000 cho 14,5 triệu đồng)'],
    ['Số lệnh chia nhỏ', 'Từ 1 đến 5', 'Nhập 1 nếu chuyển một lần; nhập 3 nếu chia nhỏ liên tiếp nhiều lệnh'],
    ['Kênh giao dịch', 'Chọn 1 giá trị', 'VietQR  |  Ví MoMo  |  Đổi Voucher  |  Cổng thanh toán'],
    ['Số TK người nhận', 'Bắt buộc', 'Số tài khoản ngân hàng/ví nhận tiền giả lập (VD: 1903777666555)'],
    ['Tên chủ TK nhận', 'Nên nhập', 'Tên người nhận hoặc đơn vị thụ hưởng giả lập'],
    ['Loại TK nhận', 'Chọn 1 giá trị', 'Nghi lừa đảo (TK mới)  |  Đơn vị uy tín (Bệnh viện/Trường)  |  Cá nhân bình thường'],
    ['Đang nghe cuộc gọi lạ', 'Có / Không', 'Chọn "Có" nếu khách vừa nghe điện thoại lạ kéo dài vừa chuyển tiền'],
    ['Dấu hiệu thiết bị / Phiên lạ', 'Mô tả ngắn', 'Máy giả lập nghi vấn  |  Đổi MK phiên vẫn sống  |  Camera giả khuôn mặt  |  Gửi dồn dập 18 lệnh  |  Thiết bị chính chủ an toàn'],
    ['Số nạn nhân liên quan', 'Từ 0 đến 4', 'Số người khác cũng vừa chuyển tiền về cùng tài khoản nhận này'],
    ['Nội dung tin nhắn / Bằng chứng', 'Tùy chọn', 'Tóm tắt đoạn chat lừa đảo hoặc lý do chuyển tiền để Trợ lý AI phân tích'],
  ];

  const sheet2Rows: string[] = [
    `<row r="1" ht="32" customHeight="1">${textCell('A1', 'HƯỚNG DẪN ĐIỀN BIỂU MẪU NHẬP HỒ SƠ — AEGISOPS', 1)}${textCell('B1', '', 1)}${textCell('C1', '', 1)}</row>`,
    `<row r="2" ht="22" customHeight="1">${textCell('A2', 'Hệ thống hỗ trợ nhập trực tiếp file Excel (.xlsx), CSV (.csv) hoặc JSON (.json) — tối đa 15 hồ sơ/lần', 2)}${textCell('B2', '', 2)}${textCell('C2', '', 2)}</row>`,
    `<row r="3" ht="8" customHeight="1"/>`,
    `<row r="4" ht="28" customHeight="1">${textCell('A4', 'Tên cột', 3)}${textCell('B4', 'Yêu cầu', 3)}${textCell('C4', 'Cách điền & Giá trị gợi ý', 3)}</row>`,
  ];

  guideEntries.forEach(([colName, req, desc], idx) => {
    const r = 5 + idx;
    const isOdd = idx % 2 === 1;
    sheet2Rows.push(
      `<row r="${r}" ht="26" customHeight="1">${textCell(`A${r}`, colName, isOdd ? 14 : 13)}${textCell(`B${r}`, req, isOdd ? 7 : 5)}${textCell(`C${r}`, desc, isOdd ? 6 : 4)}</row>`
    );
  });

  const sheet2Xml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetPr><pageSetUpPr fitToPage="1"/></sheetPr>
  <sheetViews>
    <sheetView workbookViewId="0"/>
  </sheetViews>
  <sheetFormatPr defaultRowHeight="22"/>
  <cols>
    <col min="1" max="1" width="28" customWidth="1"/>
    <col min="2" max="2" width="18" customWidth="1"/>
    <col min="3" max="3" width="68" customWidth="1"/>
  </cols>
  <sheetData>${sheet2Rows.join('')}</sheetData>
  <mergeCells count="2">
    <mergeCell ref="A1:C1"/>
    <mergeCell ref="A2:C2"/>
  </mergeCells>
  <pageMargins left="0.4" right="0.4" top="0.5" bottom="0.5" header="0.3" footer="0.3"/>
  <pageSetup orientation="landscape" fitToWidth="1" fitToHeight="0"/>
</worksheet>`;

  const contentTypesXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>`;

  const rootRelsXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>`;

  const workbookXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Mẫu Nhập Hồ sơ" sheetId="1" r:id="rId1"/>
    <sheet name="Hướng dẫn Điền Mẫu" sheetId="2" r:id="rId2"/>
  </sheets>
</workbook>`;

  const workbookRelsXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>`;

  return buildZipArchive([
    { name: '[Content_Types].xml', data: utf8Encode(contentTypesXml) },
    { name: '_rels/.rels', data: utf8Encode(rootRelsXml) },
    { name: 'xl/workbook.xml', data: utf8Encode(workbookXml) },
    { name: 'xl/_rels/workbook.xml.rels', data: utf8Encode(workbookRelsXml) },
    { name: 'xl/styles.xml', data: utf8Encode(buildStylesXml()) },
    { name: 'xl/worksheets/sheet1.xml', data: utf8Encode(sheet1Xml) },
    { name: 'xl/worksheets/sheet2.xml', data: utf8Encode(sheet2Xml) },
  ]);
};
