# PQC_ND · Ký số hậu lượng tử cho PDF và PNG

Ứng dụng web để **trải nghiệm** ký và kiểm tra chữ ký số hậu lượng tử
**ML-DSA-65** (NIST FIPS 204) trên tài liệu PDF và ảnh văn bằng PNG.
Mọi phép tính chạy trong trình duyệt; tệp không được tải lên máy chủ nào.

Tác giả: **Dr.rer.nat Mai Thế Duy (S.S DUYMT)**

## Tính năng

- **Ký**: băm SHA-384 nội dung tệp, ghép với danh tính, vai trò, mã thẩm quyền,
  thời điểm, policy, khóa công khai thành bản kê JSON chuẩn tắc, rồi ký bằng
  ML-DSA-65 (context `PQC_ND/evidence/v1`).
- **Tải tệp đã ký** `<tên>-pq-signed.png|pdf`: gói bằng chứng được nhúng ngay trong tệp.
  - PNG: chunk `iTXt` keyword `pqc-nd-evidence` trước `IEND`; tùy chọn thêm
    dải xác nhận hiển thị ở mép dưới ảnh (dải này nằm trong vùng được ký,
    nhưng tự nó không phải chữ ký).
  - PDF: dòng `%PQC_ND-EVIDENCE <base64url>` sau `%%EOF`, kèm lặp lại khối
    `startxref … %%EOF` gốc; PDF vẫn mở bình thường (đã kiểm bằng qpdf, pypdf).
  - Hash được tính trên tệp **đã gỡ khối bằng chứng**, nên gỡ ra luôn khôi phục
    đúng chuỗi byte đã ký. Vẫn có thể tải bằng chứng dạng JSON tách rời.
- **Kiểm tra**: chỉ cần thả tệp đã ký (hoặc tệp gốc + JSON), tùy chọn dán fingerprint
  tin cậy; trả về trạng thái máy đọc được và báo cáo `.verification.json`.
- Lưu ý: mở rồi lưu lại ảnh/PDF bằng phần mềm chỉnh sửa sẽ làm mất khối chữ ký.
- Khóa demo: sinh trong trình duyệt từ seed 32 byte, có thể lưu và nạp lại.

## Trạng thái kiểm tra

| Trạng thái | Ý nghĩa |
|---|---|
| `VALID_BUT_LEGAL_STATUS_UNRESOLVED` | Mật mã đúng; danh tính, thẩm quyền, hiệu lực pháp lý chưa xác lập |
| `TAMPERED` | Tệp khác bản đã ký |
| `BAD_SIGNATURE` | Chữ ký sai hoặc bản kê bị sửa |
| `UNKNOWN_SIGNER` | Khóa không khớp fingerprint người kiểm tra tin cậy |
| `UNTRUSTED_POLICY` | Thuật toán hoặc policy không được chấp nhận |
| `INCOMPLETE_EVIDENCE` | Gói bằng chứng thiếu thành phần |

Bản demo không bao giờ trả `VALID`, vì không có chứng thư, registry thẩm quyền,
TSA (RFC 3161) hay nguồn thu hồi khóa.

## Cấu trúc gói bằng chứng

```json
{
  "format": "PQC_ND-evidence/1",
  "policy": "PQC_ND-DEMO-1",
  "profile": "PNG-DETACHED-PQSIG",
  "artifact": { "file_name": "...", "media_type": "image/png", "size_bytes": 0,
                "digest_algorithm": "SHA-384", "sha384": "<hex>" },
  "signer": { "subject": "...", "role": "...", "authority_id": "...",
              "identity_assurance": "self-asserted" },
  "key": { "algorithm": "ML-DSA-65", "public_key": "<base64url>",
           "fingerprint_sha384": "<hex>", "custody": "browser-ephemeral-demo" },
  "time": { "signed_at": "<ISO 8601>", "clock_source": "signer-local-clock",
            "timestamp_ref": null },
  "status_ref": null,
  "signature": { "algorithm": "ML-DSA-65", "context": "PQC_ND/evidence/v1",
                 "signed_content": "canonical-json(evidence without signature)",
                 "encoding": "base64url", "value": "<base64url>" }
}
```

Thông điệp được ký là JSON chuẩn tắc (khóa sắp xếp đệ quy, không khoảng trắng)
của toàn bộ gói trừ trường `signature`.

## Chạy cục bộ

```bash
npm install
npm test        # kiểm thử ký/kiểm tra/giả mạo
npm run dev     # http://localhost:5173
npm run build   # xuất ra dist/
```

## Triển khai lên Vercel

Vào <https://vercel.com/new>, chọn **Import** repository `maitheduy/PQC_ND`,
giữ nguyên thiết lập (Vercel tự nhận Vite, `vercel.json` đã cấu hình sẵn) và bấm
**Deploy**. Từ đó mỗi lần push lên `main` sẽ tự động triển khai lại.

## Giới hạn

- Khóa nằm trong trình duyệt, không trong HSM/thẻ ký. Không dùng cho hồ sơ thật.
- Danh tính là tự khai; chưa có chứng thư ràng buộc khóa với tổ chức.
- Thời điểm ký lấy từ đồng hồ máy người ký; chưa có TSA, chưa kiểm tra thu hồi.
- Với PDF pháp lý, lớp PAdES/CMS theo hệ sinh thái hiện hành vẫn cần thiết;
  lớp ML-DSA ở đây là lớp bằng chứng hậu lượng tử bổ sung.
- Ảnh con dấu, chữ ký tay hay mã QR **không phải** chữ ký số.

Chữ ký ML-DSA hợp lệ chứng minh tính toàn vẹn và khả năng xác thực theo mô hình
tin cậy của hệ thống; tự nó không tạo ra giá trị pháp lý. Đây là công cụ giáo dục,
không phải ý kiến pháp lý.

## Thư viện

- [@noble/post-quantum](https://github.com/paulmillr/noble-post-quantum): ML-DSA (FIPS 204)
- [Vite](https://vite.dev)

Giấy phép: MIT
