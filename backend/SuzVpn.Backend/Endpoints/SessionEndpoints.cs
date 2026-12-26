using System.Text.Json;
using SuzVpn.Backend.Middleware;
using SuzVpn.Backend.Security;
using SuzVpn.Backend.Services;

namespace SuzVpn.Backend.Endpoints;

public static class SessionEndpoints
{
    public static void MapSessionApi(this WebApplication app)
    {
        app.MapGet("/healthz", (TimeProvider time) => Results.Json(new
        {
            status = "ok",
            version = "1.0.0",
            serverTime = time.GetUtcNow()
        }, JsonDefaults.Options));

        app.MapGet("/v1/status", async (SessionService sessions, CancellationToken ct) =>
            Results.Json(await sessions.GetStatusAsync(ct), JsonDefaults.Options));

        app.MapGet("/v1/sessions", async (SessionService sessions, CancellationToken ct) =>
            Results.Json(new { sessions = await sessions.ListSessionsAsync(ct) }, JsonDefaults.Options));

        app.MapGet("/v1/sessions/by-request/{requestId}", async (string requestId, SessionService sessions, CancellationToken ct) =>
        {
            if (requestId.Length > 64)
            {
                throw new ApiException(400, "invalid_request", "request_id is too long.");
            }

            return Results.Json(await sessions.GetByRequestAsync(requestId, ct), JsonDefaults.Options);
        });

        app.MapGet("/v1/sessions/{sessionId}", async (string sessionId, SessionService sessions, CancellationToken ct) =>
        {
            if (sessionId.Length > 64)
            {
                throw new ApiException(400, "invalid_request", "session_id is too long.");
            }

            return Results.Json(await sessions.GetSessionAsync(sessionId, ct), JsonDefaults.Options);
        });

        app.MapPost("/v1/sessions", async (HttpContext context, SessionService sessions) =>
            await CreateSessionAsync(context, sessions));

        app.MapDelete("/v1/sessions/{sessionId}", async (string sessionId, SessionService sessions, CancellationToken ct) =>
        {
            if (sessionId.Length > 64)
            {
                throw new ApiException(400, "invalid_request", "session_id is too long.");
            }

            var summary = await sessions.RevokeSessionAsync(sessionId, ct);
            return Results.Json(new { session = summary }, JsonDefaults.Options);
        });
    }

    private static async Task<IResult> CreateSessionAsync(HttpContext context, SessionService sessions)
    {
        if (context.Request.ContentLength is > 16 * 1024)
        {
            throw new ApiException(413, "invalid_request", "Request body is too large.");
        }

        CreateSessionRequestDto? request;
        try
        {
            request = await context.Request.ReadFromJsonAsync<CreateSessionRequestDto>(JsonDefaults.Options, context.RequestAborted).ConfigureAwait(false);
        }
        catch (JsonException)
        {
            throw new ApiException(400, "invalid_request", "Request body must be valid JSON.");
        }
        catch (InvalidOperationException)
        {
            throw new ApiException(400, "invalid_request", "Request body must be JSON.");
        }

        if (request is null)
        {
            throw new ApiException(400, "invalid_request", "Request body is required.");
        }

        var envelope = await sessions.CreateSessionAsync(request, context.RequestAborted).ConfigureAwait(false);
        return Results.Json(envelope, JsonDefaults.Options, statusCode: StatusCodes.Status201Created);
    }
}
