using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using SuzVpn.Backend.Middleware;
using SuzVpn.Backend.Security;
using SuzVpn.Backend.Services;
using SuzVpn.Core;
using SuzVpn.Core.Crypto;

namespace SuzVpn.Backend.Endpoints;

public static class SessionEndpoints
{
    private static readonly Regex RequestIdRegex = new("^[A-Za-z0-9_.-]{8,64}$", RegexOptions.Compiled);

    public static void MapSessionApi(this WebApplication app)
    {
        app.MapGet("/healthz", (TimeProvider time) => Results.Json(new
        {
            status = "ok",
            version = SuzVpnConstants.Version,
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

        // Validate the sealing key before creating a peer/session so an invalid key never leaves orphan state.
        // Missing/null/empty keeps the legacy plaintext contract; anything else must be canonical base64.
        var sealPublicKey = request.SealPublicKey;
        var sealedResponse = !string.IsNullOrEmpty(sealPublicKey);
        string? requestId = null;
        if (sealedResponse)
        {
            if (!EnvelopeSealer.TryDecodePublicKey(sealPublicKey, out _))
            {
                throw new ApiException(400, "invalid_request", "seal_public_key must be a canonical base64-encoded 32-byte X25519 public key.");
            }

            requestId = request.RequestId?.Trim();
            if (string.IsNullOrEmpty(requestId) || !RequestIdRegex.IsMatch(requestId))
            {
                throw new ApiException(400, "invalid_request", "request_id must match [A-Za-z0-9_.-]{8,64} when seal_public_key is used.");
            }
        }

        var envelope = await sessions.CreateSessionAsync(request, context.RequestAborted).ConfigureAwait(false);
        if (sealedResponse)
        {
            var envelopeJson = JsonSerializer.SerializeToUtf8Bytes(envelope, JsonDefaults.Options);
            SealedEnvelope sealedEnvelope;
            try
            {
                sealedEnvelope = EnvelopeSealer.Seal(envelopeJson, sealPublicKey!, requestId!);
            }
            catch (SealedEnvelopeException)
            {
                throw new ApiException(500, "seal_error", "Could not seal the session envelope.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(envelopeJson);
            }

            // Only the sanitized summary is plaintext; the connection details and preshared key stay inside the ciphertext.
            return Results.Json(new SealedSessionResponseDto
            {
                Session = envelope.Session,
                Sealed = sealedEnvelope,
                ServerTime = envelope.ServerTime
            }, JsonDefaults.Options, statusCode: StatusCodes.Status201Created);
        }

        return Results.Json(envelope, JsonDefaults.Options, statusCode: StatusCodes.Status201Created);
    }
}
