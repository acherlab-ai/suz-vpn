namespace SuzVpn.Core.Api;

public sealed class ApiException : Exception
{
    public ApiException(int statusCode, string code, string? serverMessage, string userMessage)
        : base(userMessage)
    {
        StatusCode = statusCode;
        Code = code;
        ServerMessage = serverMessage;
        UserMessage = userMessage;
    }

    public int StatusCode { get; }
    public string Code { get; }
    public string? ServerMessage { get; }
    public string UserMessage { get; }

    public bool IsUnauthorized => StatusCode == 401 || Code == "unauthorized";

    public static string UserMessageFor(string code, int statusCode)
    {
        return code switch
        {
            "unauthorized" => "API token không hợp lệ hoặc chưa được cấu hình.",
            "no_alternate_exit" => "Backend không còn IP thoát khác để đổi IP. Phiên hiện tại được giữ nguyên.",
            "max_sessions" => "Backend đã đạt giới hạn số phiên hoạt động. Hãy kết thúc phiên cũ trước.",
            "invalid_request" => "Yêu cầu tạo phiên không hợp lệ.",
            "request_conflict" => "Request ID đã được dùng cho một khóa khác. Hãy thử lại.",
            "not_found" => "Không tìm thấy phiên trên backend.",
            "driver_error" => "Backend không cấu hình được WireGuard cho phiên mới.",
            "rate_limited" => "Backend đang giới hạn tần suất yêu cầu. Hãy thử lại sau.",
            _ => statusCode switch
            {
                401 => "API token không hợp lệ hoặc chưa được cấu hình.",
                403 => "API token không có quyền thực hiện thao tác này.",
                404 => "Không tìm thấy endpoint backend. Hãy kiểm tra Backend URL.",
                409 => "Yêu cầu xung đột với trạng thái phiên hiện tại.",
                429 => "Backend đang giới hạn tần suất yêu cầu. Hãy thử lại sau.",
                >= 500 => "Backend gặp lỗi máy chủ. Hãy thử lại sau.",
                _ => $"Backend trả về lỗi HTTP {statusCode}."
            }
        };
    }
}

public sealed class NetworkRequestException : Exception
{
    public NetworkRequestException(string userMessage, Exception inner) : base(userMessage, inner)
    {
        UserMessage = userMessage;
    }

    public string UserMessage { get; }
}
