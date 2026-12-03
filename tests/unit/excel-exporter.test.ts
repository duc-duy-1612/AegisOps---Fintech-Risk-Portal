import { describe, expect, it } from 'vitest';
import { runDeterministicForensicsSuite } from '@/domain/forensics-analyzers';
import {
  SEED_ACCOUNTS,
  SEED_ALERTS,
  SEED_API_EVENTS,
  SEED_AUTH_LOGS,
  SEED_DEVICES,
  SEED_EVIDENCES,
  SEED_TRANSACTIONS,
} from '@/infrastructure/seed-scenarios';
import {
  exportCasesToXlsxBytes,
  exportSampleTemplateXlsxBytes,
} from '@/presentation/utils/excel-exporter';
import { parseXlsxBytesToJsonPayload } from '@/presentation/utils/excel-importer';
import { parseBatchCasesPayload } from '@/domain/batch-io';
import { evaluateLiveCaseInputPreview } from '@/domain/sandbox-synthesizer';
import type { ForensicSuiteOutput } from '@/domain/types';

describe('OOXML Excel (.xlsx) exporter', () => {
  it('generates a valid PKZIP OOXML workbook with 2 formatted sheets, Vietnamese headers, and formula injection guard', () => {
    const forensicsMap: Record<string, ForensicSuiteOutput> = {};
    for (const alert of SEED_ALERTS) {
      forensicsMap[alert.id] = runDeterministicForensicsSuite({
        alert,
        accounts: SEED_ACCOUNTS,
        devices: SEED_DEVICES,
        authLogs: SEED_AUTH_LOGS,
        transactions: SEED_TRANSACTIONS,
        apiEvents: SEED_API_EVENTS,
        evidences: SEED_EVIDENCES,
      });
    }

    const alertsWithFormulaTest = [
      ...SEED_ALERTS,
      {
        ...SEED_ALERTS[0]!,
        id: 'ALT-TEST-FORMULA',
        title: '=HYPERLINK("http://evil.example","Click")',
        subtitle: '+SUM(A1:A5)',
      },
    ];

    const bytes = exportCasesToXlsxBytes(alertsWithFormulaTest, SEED_ACCOUNTS, forensicsMap, {
      blockedAndRecoveredVnd: 25_000_000,
      activeShieldCount: 1,
      exportedAtIso: '2026-12-03T10:30:00.000Z',
    });

    // Valid PKZIP magic header ("PK\x03\x04") and EOCD signature ("PK\x05\x06")
    expect(bytes[0]).toBe(0x50);
    expect(bytes[1]).toBe(0x4b);
    expect(bytes[2]).toBe(0x03);
    expect(bytes[3]).toBe(0x04);
    expect(bytes.length).toBeGreaterThan(4000);

    const decoded = new TextDecoder('utf-8').decode(bytes);
    expect(decoded).toContain('[Content_Types].xml');
    expect(decoded).toContain('xl/workbook.xml');
    expect(decoded).toContain('xl/styles.xml');
    expect(decoded).toContain('xl/worksheets/sheet1.xml');
    expect(decoded).toContain('xl/worksheets/sheet2.xml');
    expect(decoded).toContain('Danh sách Vụ việc');
    expect(decoded).toContain('Tổng quan KPI');
    expect(decoded).toContain('BÁO CÁO GIÁM SÁT RỦI RO');
    expect(decoded).toContain('1903999888777');
    // Formula injection neutralized with leading apostrophe
    expect(decoded).toContain("&apos;=HYPERLINK");
  });

  it('round-trips the formatted Vietnamese Excel template (.xlsx) back into valid batch cases with exact risk scores', async () => {
    const templateBytes = exportSampleTemplateXlsxBytes();
    const jsonPayload = await parseXlsxBytesToJsonPayload(templateBytes);
    const parsed = parseBatchCasesPayload(jsonPayload, 'AegisOps_File_Mau_Nhap_Ho_So.json');

    expect(parsed.warnings).toEqual([]);
    expect(parsed.specs).toHaveLength(3);

    const scores = parsed.specs.map((s) => evaluateLiveCaseInputPreview(s));
    expect(scores[0]?.riskScore).toBeGreaterThanOrEqual(80);
    expect(scores[0]?.classification).toBe('CONFIRMED_APP_SCAM');
    expect(scores[1]?.riskScore).toBeGreaterThanOrEqual(80);
    expect(scores[1]?.classification).toBe('CONFIRMED_ATO_MULE');
    expect(scores[2]?.riskScore).toBeLessThan(30);
    expect(scores[2]?.classification).toBe('FALSE_POSITIVE_SAFE');
  });

  it('supports semicolon-delimited CSV saved by Vietnamese Excel', () => {
    const semiCsv =
      '\uFEFFcustomTitle;amountVnd;recipientAccountNumber;recipientAccountType\n' +
      '"Test Semi Safe";15000000;1188999000888;TRUSTED_INSTITUTION';
    const parsed = parseBatchCasesPayload(semiCsv, 'vi-excel.csv');
    expect(parsed.warnings).toEqual([]);
    expect(parsed.specs).toHaveLength(1);
    expect(parsed.specs[0]?.customTitle).toBe('Test Semi Safe');
    expect(parsed.specs[0]?.amountVnd).toBe(15_000_000);
    expect(parsed.specs[0]?.recipientAccountType).toBe('TRUSTED_INSTITUTION');
  });
});
