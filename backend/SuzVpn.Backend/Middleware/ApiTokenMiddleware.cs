using SuzVpn.Backend.Security;

namespace SuzVpn.Backend.Middleware;

public sealed class ApiTokenMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ApiTokenValidator _validator;

    public ApiTokenMiddleware(RequestDelegate next, ApiTokenValidator validator)
    {
        _next = next;
        _validator = validator;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        string? token = null;
        var header = context.Request.Headers.Authorization.ToString();
        if (header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            token = header["Bearer ".Length..].Trim();
        }

        if (!_validator.IsValid(token))
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            context.Response.Headers.WWWAuthenticate = "Bearer";
            await context.Response.WriteAsJsonAsync(new ApiErrorEnvelope
            {
                Error = new ApiErrorBody { Code = "unauthorized", Message = "Missing or invalid bearer token." }
            }, JsonDefaults.Options, context.RequestAborted).ConfigureAwait(false);
            return;
        }

        await _next(context).ConfigureAwait(false);
    }
}

public static class JsonDefaults
{
    public static readonly System.Text.Json.JsonSerializerOptions Options = new(System.Text.Json.JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
    };
}
