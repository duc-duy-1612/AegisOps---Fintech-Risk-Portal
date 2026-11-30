# BẢN TRÌNH CHIẾU CHUNG KẾT: AEGISOPS — ĐỘI THI NDK
*(10 trang theo đúng bố cục: Slide 1 Trang bìa • Slides 2–9 Nội dung cốt lõi • Slide 10 Cảm ơn — đồng bộ 100% với `PITCH_DECK_10_SLIDES.pdf`)*

---

## SLIDE 1 — TRANG BÌA
- **Cuộc thi:** MoMo Tech Contest 2026 • Imagine the Future Workspace
- **Tên sản phẩm:** **AEGISOPS** — Không gian Làm việc AI Phòng vệ Fintech
- **Slogan:** *"Phát hiện lừa đảo trong vài giây — đồng hành cùng đội ngũ Fintech bảo vệ người dùng Ví và Tiểu thương trước khi mất tiền."*
- **Chủ đề:** Trợ lý AI • An ninh mạng • Chống lừa đảo
- **Đội thi:** **NDK**

---

## SLIDE 2 — AI ĐANG CHỊU TỔN THẤT MỖI NGÀY TRONG THANH TOÁN SỐ?
- **Người dùng Trực tiếp — Đội ngũ Vận hành Rủi ro & An ninh Fintech:**
  - Phải mở cùng lúc 6–7 màn hình rời rạc, mất 20–40 phút cho mỗi vụ việc.
  - Quá tải cảnh báo mỗi ngày, dễ bỏ sót những vụ lừa đảo chung đường dây.
  - Áp lực vừa xử lý nhanh, vừa duyệt chặt 2 lớp và báo cáo tuân thủ ngân hàng.
- **Người được Bảo vệ Trực tiếp — Người dùng Ví Cá nhân & Tiểu thương:**
  - Người dùng cá nhân dễ sập bẫy giả danh Công an, Shipper qua điện thoại hoặc quét nhầm mã QR bị tráo tên.
  - Tiểu thương mất tiền oan vì ảnh hóa đơn chuyển khoản chỉnh sửa ngay tại quầy.
  - Khách hàng trung thực lại dễ bị khóa nhầm khi đang chuyển gấp tiền viện phí ban đêm trên điện thoại mới.
- **3 Nỗi đau cốt lõi:** Tiền tẩu tán trong vài phút • Nạn nhân tự tay chuyển tiền • Luật cứng dễ khóa nhầm.

---

## SLIDE 3 — ĐÃ CÓ XÁC THỰC KHUÔN MẶT, VÌ SAO NGƯỜI DÙNG VẪN MẤT TIỀN?
1. **Thao túng qua Cuộc gọi (Chống lừa đảo):** Kẻ gian dọa nạt kéo dài nhiều phút để chính nạn nhân tự dán số tài khoản và tự quét khuôn mặt → *AegisOps nhận diện cuộc gọi lạ, mạng lưới nhiều nạn nhân và đọc ảnh tin nhắn để cảnh báo kịp thời.*
2. **Tráo Mã QR & Hóa đơn Giả (Ví & Tiểu thương):** Mã QR gắn tên uy tín nhưng tiền về tài khoản lạ; sửa ảnh hóa đơn 1.000đ thành 15 triệu đồng → *AegisOps kiểm tra tên người nhận thật ẩn trong VietQR và đối chiếu hóa đơn trực tiếp với sổ cái gốc kèm loa báo tiền.*
3. **Chiếm Tài khoản & Lỗi Hệ thống (An ninh mạng):** Duy trì phiên đăng nhập trái phép trên máy giả lập để chia nhỏ tiền, hoặc gửi dồn dập hàng chục yêu cầu trong tích tắc → *AegisOps phát hiện phiên bất thường sau đổi mật khẩu, cụm dùng chung máy giả lập và chặn ngay yêu cầu trùng lặp.*
- **Bám sát định hướng pháp lý:** Quyết định 2345/QĐ-NHNN • Thông tư 50/2024 & Thông tư 77/2025 • Luật Bảo vệ Dữ liệu Cá nhân 91/2025.

---

## SLIDE 4 — MỘT MÀN HÌNH DUY NHẤT: TỪ PHÁT HIỆN ĐẾN CHẶN GIAO DỊCH TRONG 1 CHẠM
1. **Gom đủ bằng chứng về cùng một chỗ:** Lịch sử giao dịch, sơ đồ dòng tiền liên kết, nhật ký đăng nhập, ảnh tin nhắn và mã VietQR.
2. **AI phân tích & giải thích rõ bằng tiếng Việt:** Chấm điểm rủi ro minh bạch, vẽ mạng lưới tài khoản rác, gắn thẻ bấm đối chiếu thẳng về bằng chứng gốc và hỗ trợ hỏi đáp.
3. **Chuyên viên duyệt 2 lớp chuẩn ngân hàng:** Đề xuất và phê duyệt 1 chạm; hỗ trợ gom nhóm xử lý đồng loạt các vụ chung đường dây.
4. **Bật lá chắn Ví 3 Màu & hỗ trợ thu hồi tiền:** Chặn lệnh chuyển mới vào tài khoản lừa đảo, tạm giữ giúp khách bình tĩnh lại và hỗ trợ hoàn tiền giao dịch đã phát sinh.
- **Minh họa:** Ảnh chụp thật chế độ Xem Song song (chặn ngay 18 triệu đồng trên Ví MoMo mô phỏng).

---

## SLIDE 5 — AI HIỂU SÂU HÌNH ẢNH VÀ NGỮ CẢNH — NHƯNG KHÔNG BAO GIỜ ĐOÁN MÒ SỐ LIỆU
- **Lớp 1 — Phân tích Định lượng (Nắm quyền chấm điểm gốc):** Đo đột biến dòng tiền, truy vết mạng lưới nhiều nạn nhân, nhận diện chia nhỏ tiền và chiếm phiên — ổn định, nhất quán, không bị đánh lừa bằng câu chữ.
- **Lớp 2 — Trợ lý AI Google Gemini (Đa phương thức):** Đọc hiểu ảnh chụp tin nhắn lừa đảo & hóa đơn tiểu thương, tự bóc tách thông tin từ dữ liệu mới, tóm tắt hồ sơ và giải đáp tiếng Việt cho chuyên viên.
- **Lớp 3 — Kiểm định & Dự phòng (Chống suy diễn & chạy liên tục):** Tự đối chiếu mọi trích dẫn AI nêu ra với dữ liệu gốc, chống cài lệnh đánh lừa và dự phòng nhiều tầng để lá chắn luôn hoạt động.

---

## SLIDE 6 — CHẶN ĐÚNG KẺ LỪA ĐẢO — KHÔNG KHÓA OAN KHÁCH HÀNG THẬT LÚC KHẨN CẤP
- **Chặn đúng — Giả danh Công an (95/100 • Chặn ngay):** Vừa nghe cuộc gọi lạ 19 phút vừa dán số tài khoản (+30 điểm) • 3 nạn nhân liên tiếp đổ tiền về 1 tài khoản chung máy giả lập (+35 điểm) • Ảnh lệnh bắt giữ giả & link giả mạo (+30 điểm).
- **Bảo vệ đúng — Đóng viện phí 23:45 đêm (14/100 • An toàn):** Chuyển 35 triệu ban đêm trên máy mới (+52 điểm), nhưng tự động giảm trừ nhờ tài khoản Bệnh viện Quốc tế uy tín (-22 điểm) và xác thực chính chủ (-16 điểm).
- Chuyên viên xem đối chứng "Luật cũ vs. AegisOps" trên Tổng quan và lưu hoặc thu hồi quy tắc phản hồi bất kỳ lúc nào.

---

## SLIDE 7 — CHẶN HÓA ĐƠN GIẢ TẠI QUẦY THU NGÂN — TỰ KIỂM THỬ MỌI TÌNH HUỐNG MỚI
- **Dành cho Tiểu thương:** AI chỉ đọc chữ trên ảnh hóa đơn; kết luận *"đã nhận tiền hay chưa"* luôn đối chiếu trực tiếp với Sổ cái gốc. Phát hiện đủ 5 tình huống (đúng tiền, sửa 1.000đ thành 15 triệu, mã không tồn tại, giao dịch bị chặn, chuyển nhầm tài khoản khác) kèm Loa báo tiếng Việt; chặn định dạng ảnh không an toàn và không lưu ảnh gốc.
- **Dữ liệu Động 100%:** Biểu mẫu Kiểm thử 4 Phần tự tính lại điểm tức thì; hỗ trợ tự dán tin nhắn, tải ảnh từ máy tính, dán mã VietQR bất kỳ hoặc nạp danh sách file CSV.
- **Minh họa:** Ảnh chụp thật Chế độ Tiểu thương.

---

## SLIDE 8 — TỰ ĐỘNG HÓA HỒ SƠ PHÁP LÝ VÀ ĐÃ CHẠY TRỰC TUYẾN ỔN ĐỊNH TRÊN CLOUD
- **Hồ sơ Pháp lý NHNN & Nhật ký Kiểm toán:** Đối chiếu Quyết định 2345, Thông tư 50/77, Luật Bảo vệ Dữ liệu Cá nhân 91/2025 (mã hóa ẩn danh thông tin cá nhân); xuất biên bản PDF nền trắng 1 chạm; minh bạch rõ phần chạy thật với phần mô phỏng cuộc thi.
- **Vận hành Trực tuyến & 170 Bài Kiểm thử:** Chạy trực tuyến 24/7 trên Cloud cho nhiều Giám khảo dùng đồng thời với phiên cô lập bền vững, chống quá tải tự động, bảo chứng bởi 170 bài kiểm thử tự động và hiển thị chuẩn mọi màn hình.
- **Minh họa:** Ảnh chụp thật Phân hệ Pháp lý & Nhật ký Audit.

---

## SLIDE 9 — THAY ĐỔI CÁCH ĐỘI NGŨ FINTECH LÀM VIỆC — MỞ RỘNG LÁ CHẮN CHO CẢ HỆ SINH THÁI
- **3 Giá trị Đột phá:**
  1. **Từ 6–7 màn hình về 1 màn hình:** Rút ngắn điều tra từ hàng chục phút xuống vài giây với đầy đủ bằng chứng đối chiếu.
  2. **Ngăn chặn trước khi mất tiền:** Phòng vệ trực tiếp trên Ví, kiểm tra VietQR và đối soát hóa đơn tiểu thương.
  3. **Giảm khóa oan & sẵn sàng kiểm toán:** Bảo vệ khách hàng chân chính và xuất biên bản pháp lý 1 chạm.
- **Lộ trình 3 Giai đoạn:** Hiện tại (dùng ngay trực tuyến cho đội rủi ro) → Tích hợp Doanh nghiệp (nối luồng giao dịch thật, sổ cái ví, tra cứu tên tài khoản & đăng nhập nội bộ) → Hệ sinh thái Quốc gia (liên thông cảnh báo liên ngân hàng, bảo vệ hàng triệu người dùng và tiểu thương Việt Nam).

---

## SLIDE 10 — CẢM ƠN BAN GIÁM KHẢO!
- **AegisOps — Human Centered. AI Powered.**
- **Đội thi: NDK**
- **Trải nghiệm trực tuyến ngay (không cần đăng nhập):** `https://aegisops-momo-contest-2026.netlify.app`
