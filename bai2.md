# BÀI 2: Tối ưu Prompt (Bảo mật thông tin nhạy cảm)

## 1. Nội dung Prompt sau khi tối ưu

```text
Hãy viết cho tôi lớp VNPayPaymentService bằng Java để thực hiện tạo URL thanh toán trực tuyến qua VNPay. 
Yêu cầu cụ thể về mặt bảo mật và kỹ thuật như sau:
1. Tuyệt đối KHÔNG hardcode API Key, Hash Secret hay bất kỳ thông tin nhạy cảm nào trong mã nguồn.
2. Thiết lập cấu hình bằng cách đọc khóa bí mật (Secret Key) từ biến môi trường (Environment Variable) có tên là "VNPAY_HASH_SECRET" thông qua hàm System.getenv().
3. Viết logic kiểm tra: Nếu biến môi trường "VNPAY_HASH_SECRET" bị thiếu (trả về null hoặc rỗng), hãy ném ra một ngoại lệ IllegalStateException kèm thông điệp rõ ràng để đảm bảo an toàn hệ thống, không cho phép ứng dụng chạy trong trạng thái thiếu cấu hình bảo mật.
4. Triển khai phương thức tạo URL thanh toán nhận vào thông tin số tiền (amount), thông tin đơn hàng (orderInfo), mã giao dịch (txnRef) và trả về URL thanh toán hoàn chỉnh.
```

---

## 2. Đoạn mã nguồn Java hoàn chỉnh, an toàn do AI sinh ra

Dưới đây là mã nguồn Java của lớp `VNPayPaymentService` đáp ứng các tiêu chuẩn bảo mật trên:

```java
import java.io.UnsupportedEncodingException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.text.SimpleDateFormat;
import java.util.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public class VNPayPaymentService {

    private static final String VNP_URL = "https://sandbox.vnpayment.vn/paymentv2/vpcpay.html";
    private static final String VNP_TMN_CODE = "TC_VNPAY_DEMO"; // Mã website đăng ký với VNPay (Có thể cấu hình qua env hoặc file config)
    private static final String VNP_VERSION = "2.1.0";
    private static final String VNP_COMMAND = "pay";
    private static final String VNP_ORDER_TYPE = "other";
    private static final String VNP_RETURN_URL = "https://domain.com/vnpay-return";

    private final String hashSecret;

    public VNPayPaymentService() {
        // 🛡️ Nạp khóa bí mật từ biến môi trường
        String secret = System.getenv("VNPAY_HASH_SECRET");
        
        // 🛡️ Kiểm tra nghiêm ngặt tính tồn tại của biến môi trường
        if (secret == null || secret.trim().isEmpty()) {
            throw new IllegalStateException("Cấu hình hệ thống bị lỗi: Biến môi trường 'VNPAY_HASH_SECRET' chưa được thiết lập hoặc bị trống!");
        }
        this.hashSecret = secret;
    }

    /**
     * Tạo URL thanh toán VNPay
     * @param amount Số tiền thanh toán (VND)
     * @param orderInfo Thông tin mô tả đơn hàng
     * @param txnRef Mã tham chiếu giao dịch (duy nhất cho mỗi đơn hàng)
     * @param ipAddress Địa chỉ IP của khách hàng thực hiện giao dịch
     * @return Chuỗi URL thanh toán hoàn chỉnh sang cổng VNPay
     */
    public String createPaymentUrl(long amount, String orderInfo, String txnRef, String ipAddress) {
        Map<String, String> vnpParams = new HashMap<>();
        vnpParams.put("vnp_Version", VNP_VERSION);
        vnpParams.put("vnp_Command", VNP_COMMAND);
        vnpParams.put("vnp_TmnCode", VNP_TMN_CODE);
        vnpParams.put("vnp_Amount", String.valueOf(amount * 100)); // VNPay yêu cầu nhân 100
        vnpParams.put("vnp_CurrCode", "VND");
        vnpParams.put("vnp_TxnRef", txnRef);
        vnpParams.put("vnp_OrderInfo", orderInfo);
        vnpParams.put("vnp_OrderType", VNP_ORDER_TYPE);
        vnpParams.put("vnp_Locale", "vn");
        vnpParams.put("vnp_ReturnUrl", VNP_RETURN_URL);
        vnpParams.put("vnp_IpAddr", ipAddress);

        // Định dạng thời gian tạo giao dịch
        Calendar cld = Calendar.getInstance(TimeZone.getTimeZone("Etc/GMT+7"));
        SimpleDateFormat formatter = new SimpleDateFormat("yyyyMMddHHmmss");
        String vnpCreateDate = formatter.format(cld.getTime());
        vnpParams.put("vnp_CreateDate", vnpCreateDate);

        // Sắp xếp các tham số theo thứ tự alphabet của key để chuẩn bị tạo chữ ký
        List<String> fieldNames = new ArrayList<>(vnpParams.keySet());
        Collections.sort(fieldNames);

        StringBuilder hashData = new StringBuilder();
        StringBuilder query = new StringBuilder();
        Iterator<String> itr = fieldNames.iterator();
        
        try {
            while (itr.hasNext()) {
                String fieldName = itr.next();
                String fieldValue = vnpParams.get(fieldName);
                if ((fieldValue != null) && (fieldValue.length() > 0)) {
                    // Xây dựng chuỗi băm (hash data)
                    hashData.append(fieldName);
                    hashData.append('=');
                    hashData.append(URLEncoder.encode(fieldValue, StandardCharsets.US_ASCII.toString()));

                    // Xây dựng chuỗi query parameters
                    query.append(URLEncoder.encode(fieldName, StandardCharsets.US_ASCII.toString()));
                    query.append('=');
                    query.append(URLEncoder.encode(fieldValue, StandardCharsets.US_ASCII.toString()));

                    if (itr.hasNext()) {
                        query.append('&');
                        hashData.append('&');
                    }
                }
            }

            // Tạo chữ ký số HMAC SHA512
            String queryUrl = query.toString();
            String vnpSecureHash = hmacSHA512(hashSecret, hashData.toString());
            queryUrl += "&vnp_SecureHash=" + vnpSecureHash;

            return VNP_URL + "?" + queryUrl;
        } catch (UnsupportedEncodingException e) {
            throw new RuntimeException("Lỗi mã hóa tham số URL: " + e.getMessage(), e);
        }
    }

    /**
     * Thuật toán băm HMAC SHA512 bảo mật để tạo chữ ký số cho VNPay
     */
    private String hmacSHA512(final String key, final String data) {
        try {
            if (key == null || data == null) {
                throw new NullPointerException("Khóa hoặc dữ liệu băm không được null");
            }
            final Mac hmac512 = Mac.getInstance("HmacSHA512");
            byte[] hmacKeyBytes = key.getBytes(StandardCharsets.UTF_8);
            final SecretKeySpec secretKey = new SecretKeySpec(hmacKeyBytes, "HmacSHA512");
            hmac512.init(secretKey);
            byte[] result = hmac512.doFinal(data.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(2 * result.length);
            for (byte b : result) {
                sb.append(String.format("%02x", b & 0xff));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException | InvalidKeyException ex) {
            throw new RuntimeException("Lỗi khởi tạo thuật toán mã hóa HMAC SHA512: " + ex.getMessage(), ex);
        }
    }
}
```
