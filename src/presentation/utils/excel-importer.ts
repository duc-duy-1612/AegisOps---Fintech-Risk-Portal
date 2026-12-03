/**
 * Pure TypeScript zero-dependency OOXML (.xlsx) reader for browser & Node.js.
 * Supports BOTH Stored (method 0) and Deflate (method 8, used by Microsoft Excel)
 * ZIP entries, plus both sharedStrings.xml and inlineStr cell formats.
 *
 * Converts rows from AegisOps Vietnamese Excel templates (or English CSV-header
 * spreadsheets) directly into a clean JSON string accepted by /api/batch-import.
 */

const decodeXmlEntities = (raw: string): string =>
  raw
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex: string) =>
      String.fromCodePoint(parseInt(hex, 16))
    )
    .replace(/&#(\d+);/g, (_, dec: string) =>
      String.fromCodePoint(parseInt(dec, 10))
    )
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');

const inflateRawBytes = async (compressed: Uint8Array): Promise<Uint8Array> => {
  if (typeof DecompressionStream === 'undefined') {
    throw new Error('Trình duyệt hiện tại không hỗ trợ giải nén file .xlsx (DecompressionStream).');
  }
  const ds = new DecompressionStream('deflate-raw');
  const writer = ds.writable.getWriter();
  const copy = new Uint8Array(compressed.byteLength);
  copy.set(compressed);
  const writePromise = writer.write(copy).then(() => writer.close());
  const reader = ds.readable.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      chunks.push(value);
      total += value.byteLength;
    }
  }
  await writePromise;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const ch of chunks) {
    out.set(ch, offset);
    offset += ch.byteLength;
  }
  return out;
};

const readZipEntries = async (bytes: Uint8Array): Promise<Map<string, Uint8Array>> => {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  // Locate End of Central Directory (0x06054b50) scanning backwards
  let eocdOffset = -1;
  const minOffset = Math.max(0, bytes.byteLength - 65557);
  for (let i = bytes.byteLength - 22; i >= minOffset; i -= 1) {
    if (view.getUint32(i, true) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) {
    throw new Error('File không phải định dạng Excel .xlsx hợp lệ.');
  }

  const totalEntries = view.getUint16(eocdOffset + 10, true);
  const cdOffset = view.getUint32(eocdOffset + 16, true);
  const decoder = new TextDecoder('utf-8');
  const files = new Map<string, Uint8Array>();

  let pos = cdOffset;
  for (let i = 0; i < totalEntries; i += 1) {
    if (pos + 46 > bytes.byteLength || view.getUint32(pos, true) !== 0x02014b50) {
      break;
    }
    const method = view.getUint16(pos + 10, true);
    const compressedSize = view.getUint32(pos + 20, true);
    const nameLen = view.getUint16(pos + 28, true);
    const extraLen = view.getUint16(pos + 30, true);
    const commentLen = view.getUint16(pos + 32, true);
    const localHeaderOffset = view.getUint32(pos + 42, true);

    const name = decoder.decode(bytes.subarray(pos + 46, pos + 46 + nameLen));
    pos += 46 + nameLen + extraLen + commentLen;

    // Only decompress XML files we need
    if (!name.startsWith('xl/') || !name.endsWith('.xml')) {
      continue;
    }

    if (localHeaderOffset + 30 > bytes.byteLength) continue;
    const lNameLen = view.getUint16(localHeaderOffset + 26, true);
    const lExtraLen = view.getUint16(localHeaderOffset + 28, true);
    const dataStart = localHeaderOffset + 30 + lNameLen + lExtraLen;
    const rawSlice = bytes.subarray(dataStart, dataStart + compressedSize);

    if (method === 0) {
      files.set(name, rawSlice);
    } else if (method === 8) {
      files.set(name, await inflateRawBytes(rawSlice));
    }
  }

  return files;
};

const colRefToIndex = (cellRef: string): number => {
  const letters = cellRef.replace(/\d+/g, '').toUpperCase();
  let col = 0;
  for (let i = 0; i < letters.length; i += 1) {
    col = col * 26 + (letters.charCodeAt(i) - 64);
  }
  return Math.max(0, col - 1);
};

const parseSharedStrings = (xml: string): string[] => {
  const out: string[] = [];
  const siRegex = /<si\b[^>]*>([\s\S]*?)<\/si>/g;
  let siMatch: RegExpExecArray | null;
  while ((siMatch = siRegex.exec(xml)) !== null) {
    const inner = siMatch[1] ?? '';
    const tRegex = /<t\b[^>]*>([\s\S]*?)<\/t>/g;
    let tMatch: RegExpExecArray | null;
    let combined = '';
    while ((tMatch = tRegex.exec(inner)) !== null) {
      combined += decodeXmlEntities(tMatch[1] ?? '');
    }
    out.push(combined);
  }
  return out;
};

const parseWorksheetRows = (xml: string, sharedStrings: string[]): string[][] => {
  const rows: string[][] = [];
  const rowRegex = /<row\b[^>]*>([\s\S]*?)<\/row>/g;
  let rowMatch: RegExpExecArray | null;

  while ((rowMatch = rowRegex.exec(xml)) !== null) {
    const rowBody = rowMatch[1] ?? '';
    const cells: string[] = [];
    const cellRegex = /<c\b([^>]*)>([\s\S]*?)<\/c>/g;
    let cellMatch: RegExpExecArray | null;

    while ((cellMatch = cellRegex.exec(rowBody)) !== null) {
      const attrs = cellMatch[1] ?? '';
      const inner = cellMatch[2] ?? '';
      const refMatch = attrs.match(/\br="([A-Z]+\d+)"/i);
      const typeMatch = attrs.match(/\bt="([^"]+)"/i);
      const colIdx = refMatch ? colRefToIndex(refMatch[1]!) : cells.length;
      const cellType = typeMatch ? typeMatch[1] : 'n';

      let val = '';
      if (cellType === 'inlineStr') {
        const tRegex = /<t\b[^>]*>([\s\S]*?)<\/t>/g;
        let tm: RegExpExecArray | null;
        while ((tm = tRegex.exec(inner)) !== null) {
          val += decodeXmlEntities(tm[1] ?? '');
        }
      } else if (cellType === 's') {
        const vMatch = inner.match(/<v>([\s\S]*?)<\/v>/);
        const idx = vMatch ? Number(vMatch[1]) : -1;
        val = idx >= 0 && idx < sharedStrings.length ? sharedStrings[idx]! : '';
      } else if (cellType === 'b') {
        const vMatch = inner.match(/<v>([\s\S]*?)<\/v>/);
        val = vMatch?.[1] === '1' ? 'true' : 'false';
      } else {
        const vMatch = inner.match(/<v>([\s\S]*?)<\/v>/);
        val = vMatch ? decodeXmlEntities(vMatch[1] ?? '') : '';
      }

      while (cells.length <= colIdx) {
        cells.push('');
      }
      cells[colIdx] = val.trim();
    }

    if (cells.some((c) => c.length > 0)) {
      rows.push(cells);
    }
  }

  return rows;
};

const normalizeHeaderKey = (h: string): string => {
  const lower = h.trim().toLowerCase();
  if (lower === 'customtitle' || lower.includes('tiêu đề')) return 'customTitle';
  if (lower === 'sendername' || lower.includes('tên người chuyển')) return 'senderName';
  if (lower === 'senderaccountnumber' || lower.includes('tk người chuyển'))
    return 'senderAccountNumber';
  if (lower === 'senderavgtxvnd') return 'senderAvgTxVnd';
  if (lower === 'amountvnd' || lower.includes('số tiền')) return 'amountVnd';
  if (lower === 'splittxcount' || lower.includes('chia nhỏ')) return 'splitTxCount';
  if (lower === 'channel' || lower.includes('kênh giao dịch')) return 'channel';
  if (lower === 'recipientaccountnumber' || lower.includes('số tk người nhận') || lower.includes('số tài khoản nhận'))
    return 'recipientAccountNumber';
  if (lower === 'recipientownername' || lower.includes('tên chủ tk') || lower.includes('chủ tài khoản nhận'))
    return 'recipientOwnerName';
  if (lower === 'recipientaccounttype' || lower.includes('loại tk')) return 'recipientAccountType';
  if (lower === 'recipientaccountagedays') return 'recipientAccountAgeDays';
  if (lower === 'crossvictimfanincount' || lower.includes('số nạn nhân'))
    return 'crossVictimFanInCount';
  if (lower === 'deviceintegrity') return 'deviceIntegrity';
  if (lower === 'sessionsecurity') return 'sessionSecurity';
  if (lower === 'incallcoerciondetected' || lower.includes('cuộc gọi lạ'))
    return 'inCallCoercionDetected';
  if (lower === 'deepfakeorvirtualcamdetected') return 'deepfakeOrVirtualCamDetected';
  if (lower === 'apiconcurrentrequests100ms') return 'apiConcurrentRequests100ms';
  if (lower === 'webhookhmacvalid') return 'webhookHmacValid';
  if (lower.includes('dấu hiệu thiết bị') || lower.includes('phiên lạ'))
    return 'securitySignalVi';
  if (lower === 'rawtranscript' || lower.includes('nội dung tin nhắn') || lower.includes('bằng chứng'))
    return 'rawTranscript';
  return h.trim();
};

const mapVietnameseRowToBatchRecord = (rawRec: Record<string, string>): Record<string, unknown> => {
  const out: Record<string, unknown> = { ...rawRec };

  // Normalize channel
  if (rawRec.channel) {
    const ch = rawRec.channel.toLowerCase();
    if (ch.includes('vietqr') || ch.includes('qr')) out.channel = 'VIETQR';
    else if (ch.includes('momo') || ch.includes('p2p') || ch.includes('ví'))
      out.channel = 'P2P_WALLET';
    else if (ch.includes('voucher') || ch.includes('đổi thưởng')) out.channel = 'VOUCHER_REDEEM';
    else if (ch.includes('cổng') || ch.includes('gateway')) out.channel = 'PAYMENT_GATEWAY';
  }

  // Normalize recipientAccountType
  if (rawRec.recipientAccountType) {
    const rt = rawRec.recipientAccountType.toLowerCase();
    if (rt.includes('uy tín') || rt.includes('bệnh viện') || rt.includes('trường') || rt.includes('trusted')) {
      out.recipientAccountType = 'TRUSTED_INSTITUTION';
      if (!rawRec.recipientAccountAgeDays) out.recipientAccountAgeDays = 1950;
    } else if (rt.includes('cá nhân bình thường') || rt === 'consumer') {
      out.recipientAccountType = 'CONSUMER';
    } else {
      out.recipientAccountType = 'MULE_SUSPECT';
      if (!rawRec.recipientAccountAgeDays) out.recipientAccountAgeDays = 4;
    }
  }

  // Normalize combined Vietnamese securitySignalVi column into technical fields
  if (rawRec.securitySignalVi) {
    const sig = rawRec.securitySignalVi.toLowerCase();
    if (sig.includes('chính chủ') || sig.includes('an toàn') || sig.includes('trusted')) {
      out.deviceIntegrity = 'TRUSTED_PERSONAL_DEVICE';
      out.sessionSecurity = 'BIOMETRIC_FACEID_PASSED';
    } else {
      if (sig.includes('nước ngoài') || sig.includes('foreign')) {
        out.deviceIntegrity = 'UNRECOGNIZED_FOREIGN_IP';
      } else {
        out.deviceIntegrity = 'SHARED_EMULATOR_ROOTED';
      }
      if (sig.includes('đổi mk') || sig.includes('đổi mật khẩu') || sig.includes('vẫn sống')) {
        out.sessionSecurity = 'SESSION_SURVIVED_PASSWORD_RESET';
      }
      if (sig.includes('camera') || sig.includes('deepfake') || sig.includes('video')) {
        out.deepfakeOrVirtualCamDetected = true;
      }
      if (sig.includes('dồn dập') || sig.includes('lệnh/100ms') || sig.includes('thiếu chữ ký')) {
        const burstMatch = sig.match(/(\d+)\s*lệnh/);
        out.apiConcurrentRequests100ms = burstMatch ? Number(burstMatch[1]) : 18;
        out.webhookHmacValid = false;
      }
    }
  }

  // Strip Excel leading apostrophe escape if present
  for (const key of Object.keys(out)) {
    const v = out[key];
    if (typeof v === 'string' && v.startsWith("'")) {
      out[key] = v.slice(1);
    }
  }

  return out;
};

/**
 * Parses a binary .xlsx workbook into a JSON payload string suitable for /api/batch-import.
 */
export const parseXlsxBytesToJsonPayload = async (bytes: Uint8Array): Promise<string> => {
  const files = await readZipEntries(bytes);
  const decoder = new TextDecoder('utf-8');

  const sharedStringsRaw = files.get('xl/sharedStrings.xml');
  const sharedStrings = sharedStringsRaw
    ? parseSharedStrings(decoder.decode(sharedStringsRaw))
    : [];

  const sheet1Raw = files.get('xl/worksheets/sheet1.xml');
  if (!sheet1Raw) {
    throw new Error('Không tìm thấy trang dữ liệu đầu tiên (sheet1.xml) trong file Excel.');
  }

  const allRows = parseWorksheetRows(decoder.decode(sheet1Raw), sharedStrings);
  if (allRows.length < 2) {
    throw new Error('File Excel chưa có đủ dòng tiêu đề và dòng dữ liệu vụ việc.');
  }

  // Auto-locate the header row (handles both formatted template with Row 1-2 title banners and raw spreadsheets)
  let headerRowIdx = -1;
  for (let i = 0; i < Math.min(8, allRows.length); i += 1) {
    const normalized = allRows[i]!.map(normalizeHeaderKey);
    const hasTitle = normalized.includes('customTitle');
    const hasAmountOrRec =
      normalized.includes('amountVnd') || normalized.includes('recipientAccountNumber');
    if (hasTitle && hasAmountOrRec) {
      headerRowIdx = i;
      break;
    }
  }

  if (headerRowIdx < 0) {
    throw new Error(
      'Không nhận diện được các cột chuẩn trong file Excel. Vui lòng bấm nút "File mẫu" để tải đúng biểu mẫu.'
    );
  }

  const headerKeys = allRows[headerRowIdx]!.map(normalizeHeaderKey);
  const dataRows = allRows.slice(headerRowIdx + 1).filter((r) => {
    const first = (r[0] ?? '').trim().toUpperCase();
    if (!first || first.startsWith('TỔNG KẾT') || first.startsWith('TỔNG CỘNG')) return false;
    return r.some((cell) => cell.trim().length > 0);
  });

  const records = dataRows.slice(0, 15).map((cols) => {
    const rawRec: Record<string, string> = {};
    headerKeys.forEach((key, idx) => {
      if (key && cols[idx] !== undefined && cols[idx] !== '') {
        rawRec[key] = cols[idx]!;
      }
    });
    return mapVietnameseRowToBatchRecord(rawRec);
  });

  return JSON.stringify(records);
};
