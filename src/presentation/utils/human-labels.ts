import type {
  Account,
  AuditLogEntry,
  AuthSessionLog,
  FraudAlert,
  Transaction,
} from '@/domain/types';

export interface HumanAuditLabel {
  actorVi: string;
  actorBadgeClass: string;
  actionVi: string;
}

const ACTOR_LABEL_MAP: Record<
  AuditLogEntry['actor'],
  { label: string; badgeClass: string }
> = {
  AI_AGENT: {
    label: 'Trợ lý AI',
    badgeClass: 'bg-violet-500/15 text-violet-200 border-violet-500/35',
  },
  OPS_ANALYST: {
    label: 'Quản lý / Chuyên viên',
    badgeClass: 'bg-amber-500/15 text-amber-200 border-amber-500/35',
  },
  CONSUMER_SHIELD: {
    label: 'Lá chắn Ví & Tiểu thương',
    badgeClass: 'bg-emerald-500/15 text-emerald-200 border-emerald-500/35',
  },
};

const ACTION_LABEL_MAP: Record<string, string> = {
  INVESTIGATION_COMPLETED: 'Hoàn tất phân tích vụ việc',
  PLAYBOOK_PROPOSED_BY_L1: 'Chuyên viên L1 đã trình phương án lên Quản lý L2',
  PLAYBOOK_APPROVED_AND_SHIELD_ACTIVE: 'Quản lý L2 đã phê duyệt & bật Lá chắn chặn',
  PLAYBOOK_DISMISSED_SAFE: 'Đã xác nhận giao dịch an toàn (Không khóa oan)',
  CLAWBACK_AND_VICTIM_REFUND_EXECUTED: 'Đã thu hồi & hoàn trả tiền về ví nạn nhân',
  CLAWBACK_EXECUTED: 'Đã thu hồi & hoàn trả tiền về ví nạn nhân',
  CLAWBACK_PARTIAL_EXECUTED: 'Đã thu hồi một phần tiền về ví nạn nhân',
  REALTIME_WALLET_TRANSFER_INTERCEPTED: 'Lá chắn Ví đã chặn đứng giao dịch lừa đảo',
  WALLET_TRANSFER_HELD_COOLING_OFF: 'Đã tạm giữ giao dịch để khách bình tĩnh kiểm tra',
  WALLET_TRANSFER_SETTLED: 'Giao dịch chuyển tiền hợp lệ đã hoàn tất',
  CONSUMER_SELF_RESCUE_CONFIRMED: 'Khách hàng đã tự hủy giao dịch lừa đảo kịp thời',
  CONSUMER_ESCALATED_SCAM_REPORT: 'Khách hàng gửi báo cáo nghi lừa đảo lên trung tâm',
  MERCHANT_RECEIPT_VERIFIED_MATCH: 'Tiểu thương: Hóa đơn khớp giao dịch thật trên sổ cái',
  MERCHANT_RECEIPT_FORGED_PHOTOSHOP_AMOUNT_MISMATCH:
    'Tiểu thương: Phát hiện hóa đơn bị sửa số tiền',
  MERCHANT_RECEIPT_NOT_FOUND: 'Tiểu thương: Không tìm thấy giao dịch trên sổ cái',
  MERCHANT_RECEIPT_BLOCKED: 'Tiểu thương: Giao dịch đã bị chặn, tiền chưa vào sổ cái',
  MERCHANT_RECEIPT_WRONG_RECIPIENT: 'Tiểu thương: Hóa đơn chuyển nhầm sang tài khoản khác',
  MERCHANT_VISION_VERIFIED: 'Tiểu thương: Đã quét ảnh hóa đơn & đối chiếu sổ cái',
  BATCH_TRIAGE_EXECUTED: 'Đã xử lý đồng loạt cụm vụ việc chung đường dây',
  HITL_MEMORY_CREATED: 'Đã lưu phản hồi điều chỉnh từ chuyên viên',
  HITL_MEMORY_APPROVED: 'Đã phê duyệt quy tắc phản hồi chuyên viên',
  HITL_MEMORY_REVOKED: 'Đã thu hồi quy tắc phản hồi chuyên viên',
  ANALYST_OVERRIDE_APPLIED: 'Chuyên viên đã điều chỉnh kết luận vụ việc',
  SIMO_PUSH_SIMULATED: 'Đã tạo bản tin báo cáo SIMO (mô phỏng)',
  SANDBOX_CASE_CREATED: 'Đã tạo hồ sơ kiểm thử mới',
  BATCH_CSV_IMPORTED: 'Đã nhập danh sách vụ việc từ file CSV/JSON',
  SHIELD_RULE_ADDED: 'Đã thêm số tài khoản vào danh sách chặn',
  SHIELD_RULE_TOGGLED: 'Đã bật/tắt quy tắc Lá chắn Ví',
  WORKSPACE_RESET: 'Đã đặt lại dữ liệu mẫu ban đầu',
};

export const formatHumanAuditLabel = (aud: AuditLogEntry): HumanAuditLabel => {
  const actorMeta = ACTOR_LABEL_MAP[aud.actor] ?? {
    label: 'Hệ thống',
    badgeClass: 'bg-slate-800 text-slate-300 border-slate-700',
  };
  const direct = ACTION_LABEL_MAP[aud.action];
  if (direct) {
    return {
      actorVi: actorMeta.label,
      actorBadgeClass: actorMeta.badgeClass,
      actionVi: direct,
    };
  }
  // Prefix match fallback for actions that include suffixes like `... • TXN-...`
  const baseKey = aud.action.split(/[•\s]/)[0]?.trim() ?? aud.action;
  const matched = ACTION_LABEL_MAP[baseKey];
  if (matched) {
    return {
      actorVi: actorMeta.label,
      actorBadgeClass: actorMeta.badgeClass,
      actionVi: matched,
    };
  }
  const readableFallback = baseKey
    .toLowerCase()
    .replace(/_/g, ' ')
    .replace(/^\w/, (c) => c.toUpperCase());
  return {
    actorVi: actorMeta.label,
    actorBadgeClass: actorMeta.badgeClass,
    actionVi: readableFallback,
  };
};

export const formatAuthEventVi = (eventType: AuthSessionLog['eventType']): string => {
  switch (eventType) {
    case 'PASSWORD_CHANGE':
      return 'Khách hàng đổi mật khẩu';
    case 'SESSION_SURVIVED_RESET':
      return 'Cảnh báo: Phiên cũ vẫn hoạt động sau khi đổi mật khẩu';
    case 'REFRESH_TOKEN_REPLAY':
      return 'Cảnh báo: Dùng lại mã phiên cũ trên máy lạ';
    case 'BIOMETRIC_STEP_UP_PASS':
      return 'Đã xác thực khuôn mặt (QĐ 2345)';
    case 'LOGIN_SUCCESS':
      return 'Đăng nhập thành công';
    default:
      return 'Hoạt động đăng nhập';
  }
};

export const formatChannelVi = (channel: Transaction['channel']): string => {
  switch (channel) {
    case 'P2P_WALLET':
      return 'Chuyển tiền Ví MoMo';
    case 'VIETQR':
      return 'Quét mã VietQR';
    case 'VOUCHER_REDEEM':
      return 'Đổi thưởng / Hoàn tiền Voucher';
    case 'PAYMENT_GATEWAY':
      return 'Cổng Thanh toán Thương mại';
    default:
      return channel;
  }
};

export const formatAccountDisplay = (
  accountId: string,
  accounts: readonly Account[]
): string => {
  const acc = accounts.find((a) => a.id === accountId);
  if (!acc) return accountId;
  return `${acc.ownerName} (${acc.accountNumber})`;
};

export const formatTxStatusVi = (status: string): string => {
  switch (status) {
    case 'SETTLED':
    case 'COMPLETED':
      return 'Đã hoàn tất';
    case 'BLOCKED':
      return 'Đã bị chặn';
    case 'HELD':
      return 'Đang tạm giữ';
    case 'REVERSED':
      return 'Đã hoàn trả';
    default:
      return status;
  }
};

export const formatRegulatoryStatusVi = (code: string): string => {
  switch (code) {
    case 'REQUIREMENT_MAPPED':
      return 'Đã đối chiếu quy định';
    case 'CERTIFICATION_NOT_VERIFIED':
      return 'Chưa kiểm định chứng nhận';
    case 'LEGAL_REVIEW_REQUIRED':
      return 'Cần pháp chế rà soát';
    case 'VERIFIED':
      return 'Đã xác minh';
    case 'NOT_APPLICABLE':
      return 'Không áp dụng';
    default:
      return code;
  }
};

/**
 * Softens cryptic machine IDs and specialist fintech/security jargon inside
 * display-only Vietnamese descriptions (audit logs, forensic summaries, tool steps)
 * while preserving underlying data and test contracts.
 */
export const humanizeVietnameseText = (
  raw: string,
  accounts: readonly Account[] = []
): string => {
  if (!raw) return raw;
  let text = raw;

  // Replace raw account IDs like ACC-MULE-903 / ACC-USR-103 with readable owner name + account number
  for (const acc of accounts) {
    const cleanName = acc.ownerName.split('(')[0]?.trim() || acc.ownerName;
    const escapedId = acc.id.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    text = text.replace(
      new RegExp(`\\bTK\\s+${escapedId}\\b`, 'g'),
      `tài khoản ${cleanName} (${acc.accountNumber})`
    );
    text = text.replace(
      new RegExp(`\\b${escapedId}\\b`, 'g'),
      `${cleanName} (${acc.accountNumber})`
    );
  }

  // Replace technical device/machine jargon with everyday Vietnamese (longer phrases first to avoid duplication)
  const replacements: [RegExp, string][] = [
    [/\bmáy giả lập\s+DEV-EMU-666\b/gi, 'máy giả lập nghi vấn'],
    [/\bDEV-EMU-666\b/g, 'máy giả lập nghi vấn'],
    [/\bBusiness Logic Abuse\b/gi, 'Lợi dụng lỗi thanh toán'],
    [/\bSmart False Positive\b/gi, 'Tránh khóa oan'],
    [/\bCyber ATO\b/gi, 'Chiếm đoạt tài khoản'],
    [/\bPersistent Session Hijack\b/gi, 'Chiếm giữ phiên đăng nhập'],
    [/^APP Fraud\b/i, 'Lừa đảo thao túng tâm lý'],
    [/\bAPP Fraud\b/gi, 'lừa đảo thao túng tâm lý'],
    [/\bSmurfing Entropy\b/gi, 'chỉ số chia nhỏ giao dịch'],
    [/\bSmurfing\b/gi, 'chia nhỏ giao dịch'],
    [/\bMule Cluster\b/gi, 'nhóm tài khoản nghi lừa đảo'],
    [/\bMule Ring\b/gi, 'đường dây tài khoản rác'],
    [/\bTài khoản Mule\b/g, 'Tài khoản nhận nghi lừa đảo'],
    [/\btài khoản Mule\b/g, 'tài khoản nhận nghi lừa đảo'],
    [/\bTK\s+Mule\b/gi, 'tài khoản nghi lừa đảo'],
    [/\bMule\b/g, 'tài khoản nghi lừa đảo'],
    [/\bFan-In\b/gi, 'nhiều nạn nhân chuyển về cùng 1 tài khoản'],
    [/\bRace Condition\s*\(TOCTOU\)/gi, 'gửi nhiều lệnh cùng lúc để trục lợi'],
    [/\bRace Condition\b/gi, 'gửi nhiều lệnh cùng lúc'],
    [/\bTOCTOU\b/g, 'gửi nhiều lệnh cùng lúc'],
    [/\bRefresh Token Replay\b/gi, 'dùng lại phiên đăng nhập cũ trên máy lạ'],
    [/\bRefresh Token\b/gi, 'phiên đăng nhập cũ'],
    [/\bWebhook HMAC\b/gi, 'chữ ký xác nhận thanh toán'],
    [/\bWebhook\b/gi, 'thông báo thanh toán'],
    [/\bCallback\b/gi, 'Phản hồi xác nhận'],
    [/\bchữ ký HMAC\b/gi, 'chữ ký xác nhận bảo mật'],
    [/\bTrust Dampeners?\b/gi, 'điểm tin cậy giảm trừ rủi ro'],
    [/\bShadow Mode\b/gi, 'so sánh đối chứng'],
    [/\bPlaybook\b/gi, 'phương án xử lý'],
    [/\bClawback\b/gi, 'thu hồi & hoàn tiền'],
    [/\bBipartite\b/gi, 'liên kết thiết bị'],
    [/\bIn-Call Coercion\b/gi, 'vừa nghe điện thoại lạ vừa chuyển tiền'],
    [/\bZ-Score\b/gi, 'mức lệch so với chi tiêu thường ngày'],
    [/\bATO\b/g, 'chiếm đoạt tài khoản'],
    [/\bBiometric Step-Up\b/gi, 'xác thực khuôn mặt'],
    [/\bLiveness\b/gi, 'nhận diện khuôn mặt thật'],
    [/\bIDOR\b/g, 'truy cập trái phép'],
    [/\bIdempotency\b/gi, 'chống lặp giao dịch'],
    [/\bPII\b/g, 'thông tin cá nhân'],
    [/\bAuto-Clear\b/gi, 'đóng tự động ca an toàn'],
  ];

  for (const [pattern, replacement] of replacements) {
    text = text.replace(pattern, replacement);
  }

  return text;
};

export interface PlainCaseStory {
  headlineVi: string;
  senderLabelVi: string;
  recipientLabelVi: string;
  totalAmountVnd: number;
  storyVi: string;
  nextStepVi: string;
}

export const buildPlainCaseStory = (params: {
  alert: FraudAlert;
  accounts: readonly Account[];
  transactions: readonly Transaction[];
  hasReport: boolean;
  isMitigated: boolean;
  isSafe: boolean;
}): PlainCaseStory => {
  const { alert, accounts, transactions, hasReport, isMitigated, isSafe } = params;
  const sender = accounts.find((a) => a.id === alert.primaryAccountId);
  const recipient = accounts.find((a) => a.id === alert.targetRecipientAccountId);
  const relatedTxs = transactions.filter(
    (t) => t.alertId === alert.id && t.txKind !== 'CLAWBACK_REVERSAL'
  );
  const totalAmountVnd = relatedTxs.reduce((sum, t) => sum + t.amountVnd, 0);

  const senderLabelVi = sender
    ? `${sender.ownerName} • STK ${sender.accountNumber}`
    : alert.primaryAccountId;
  const recipientLabelVi = recipient
    ? `${recipient.ownerName} • STK ${recipient.accountNumber}`
    : alert.targetRecipientAccountId;

  let storyVi = alert.traditionalRuleReason || alert.subtitle;
  if (alert.scenarioCode === 'MULTIMODAL_APP_FRAUD') {
    storyVi =
      'Chị Nguyễn Thị Thu Hà bị kẻ giả danh Công an gọi điện đe dọa suốt 19 phút, ép tự quét khuôn mặt chuyển 25 triệu đồng sang tài khoản lạ. Ngoài chị Hà còn có nạn nhân khác cũng vừa chuyển tiền về cùng tài khoản này.';
  } else if (alert.scenarioCode === 'CYBER_ATO_MULE') {
    storyVi =
      'Dù anh Lê Minh Tuấn đã đổi mật khẩu, kẻ gian vẫn giữ được phiên đăng nhập cũ trên máy giả lập và liên tiếp chia nhỏ 48 triệu đồng thành 3 lệnh 16 triệu để tẩu tán qua 3 tài khoản rác dùng chung máy.';
  } else if (alert.scenarioCode === 'BUSINESS_LOGIC_RACE') {
    storyVi =
      'Một tài khoản mới mở 12 ngày gửi dồn dập 12 yêu cầu cùng lúc trong tích tắc để nhân bản mã hoàn tiền 6 triệu đồng, kèm tín hiệu xác nhận thanh toán giả mạo không có chữ ký bảo mật.';
  } else if (alert.scenarioCode === 'SMART_FALSE_POSITIVE') {
    storyVi =
      'Anh Trần Đức Anh chuyển 35 triệu lúc 23:45 đêm trên điện thoại mới sang tài khoản Bệnh viện Đa khoa Quốc tế để đóng viện phí cấp cứu. Hệ thống luật cũ dễ khóa nhầm, nhưng thực tế đây là giao dịch hợp lệ của chính chủ.';
  }

  let nextStepVi = 'Bấm nút "Bước 1: Chạy AI Điều tra" ở cột bên phải để xem phân tích chi tiết.';
  if (isMitigated) {
    nextStepVi =
      'Vụ việc đã được duyệt chặn! Bạn có thể bấm "Ví MoMo" để thử chuyển tiền và xem Lá chắn chặn ngay, hoặc bấm "Thu hồi & Hoàn trả" nếu có giao dịch đã chuyển.';
  } else if (isSafe) {
    nextStepVi = 'Vụ việc đã được đóng ở trạng thái An toàn để không khóa oan khách hàng thật.';
  } else if (hasReport) {
    nextStepVi =
      'AI đã phân tích xong. Bấm nút vàng "Bước 2: Duyệt & Bật Lá chắn" ở cột bên phải để kích hoạt bảo vệ trên Ví.';
  }

  return {
    headlineVi: alert.title,
    senderLabelVi,
    recipientLabelVi,
    totalAmountVnd,
    storyVi,
    nextStepVi,
  };
};
