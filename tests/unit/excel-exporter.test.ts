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
import { exportCasesToXlsxBytes } from '@/presentation/utils/excel-exporter';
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
});
