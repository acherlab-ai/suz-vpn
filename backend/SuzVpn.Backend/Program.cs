using System.Text.Json;
using System.Text.Json.Serialization;
using SuzVpn.Backend;
using SuzVpn.Backend.Endpoints;
using SuzVpn.Backend.Middleware;
using SuzVpn.Backend.Security;
using SuzVpn.Backend.Services;
using SuzVpn.Backend.Services.WireGuard;

var builder = WebApplication.CreateBuilder(args);

// Environment variables (SUZ_*) are the production configuration source.
builder.Configuration.AddEnvironmentVariables();
var backendOptions = BackendOptions.FromConfiguration(builder.Configuration, builder.Environment);
builder.Services.AddSingleton(backendOptions);
builder.Services.AddSingleton<TimeProvider>(TimeProvider.System);
builder.Services.AddSingleton<ApiTokenValidator>(_ => new ApiTokenValidator(backendOptions.ApiToken));

if (!builder.Environment.IsEnvironment("Testing"))
{
    builder.WebHost.UseUrls(backendOptions.ListenUrl);
}

builder.Logging.ClearProviders();
builder.Logging.AddSimpleConsole(options =>
{
    options.SingleLine = true;
    options.TimestampFormat = "yyyy-MM-dd HH:mm:ss ";
    options.UseUtcTimestamp = true;
});
builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);
builder.Logging.AddFilter("Microsoft.Hosting.Lifetime", LogLevel.Information);

builder.Services.ConfigureHttpJsonOptions(options =>
{
    options.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
    options.SerializerOptions.DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull;
    options.SerializerOptions.PropertyNameCaseInsensitive = true;
});

builder.Services.AddSingleton(_ => new SessionStore(backendOptions.DataDir));
builder.Services.AddSingleton<IWireGuardDriver>(sp =>
{
    if (backendOptions.WgDriver == "memory")
    {
        return new InMemoryWireGuardDriver();
    }

    return new LinuxWireGuardDriver(backendOptions, sp.GetRequiredService<ILogger<LinuxWireGuardDriver>>());
});
builder.Services.AddSingleton<SessionService>();
builder.Services.AddHostedService<SessionBootstrapService>();
builder.Services.AddHostedService<SessionSweeperService>();

var app = builder.Build();

// 1) Security headers and no-store caching for everything.
app.Use(async (context, next) =>
{
    context.Response.Headers.CacheControl = "no-store";
    context.Response.Headers.XContentTypeOptions = "nosniff";
    context.Response.Headers.XFrameOptions = "DENY";
    context.Response.Headers["Referrer-Policy"] = "no-referrer";
    await next(context).ConfigureAwait(false);
});

// 2) Uniform JSON error envelope. Internal exception details never leave the server.
app.Use(async (context, next) =>
{
    try
    {
        await next(context).ConfigureAwait(false);
    }
    catch (ApiException ex)
    {
        if (!context.Response.HasStarted)
        {
            context.Response.Clear();
            context.Response.StatusCode = ex.StatusCode;
            await context.Response.WriteAsJsonAsync(new ApiErrorEnvelope
            {
                Error = new ApiErrorBody { Code = ex.Code, Message = ex.Message }
            }, JsonDefaults.Options, context.RequestAborted).ConfigureAwait(false);
        }
    }
    catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
    {
        // Client closed the connection.
    }
    catch (Exception ex)
    {
        var logger = context.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("SuzVpn.Backend.Error");
        logger.LogError("Unhandled error on {Method} {Path}: {ErrorType}", context.Request.Method, context.Request.Path, ex.GetType().Name);
        if (!context.Response.HasStarted)
        {
            context.Response.Clear();
            context.Response.StatusCode = StatusCodes.Status500InternalServerError;
            await context.Response.WriteAsJsonAsync(new ApiErrorEnvelope
            {
                Error = new ApiErrorBody { Code = "internal_error", Message = "Internal server error." }
            }, JsonDefaults.Options, context.RequestAborted).ConfigureAwait(false);
        }
    }
});

// 3) Bearer authentication for the control API only. /healthz stays public and data-free.
app.UseWhen(context => context.Request.Path.StartsWithSegments("/v1"), branch =>
{
    branch.UseMiddleware<ApiTokenMiddleware>();
});

app.MapSessionApi();
app.Logger.LogInformation("SUZ VPN Session API starting: driver={Driver}, maxTtlSeconds={MaxTtl}, exitIpCount={ExitIpCount}",
    backendOptions.WgDriver, backendOptions.MaxTtlSeconds, backendOptions.ExitIps.Count);
app.Run();

public partial class Program
{
}
