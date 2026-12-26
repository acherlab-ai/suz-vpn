using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace SuzVpn.Client.Services;

public sealed record ProcessResult(int ExitCode, string StandardOutput, string StandardError, bool TimedOut, bool Started)
{
    public bool Success => Started && !TimedOut && ExitCode == 0;
}

/// <summary>Runs native helper processes with captured output and hard timeouts. Never pass secrets on the command line.</summary>
public static class ProcessRunner
{
    private const string PowerShellPrelude =
        "$ErrorActionPreference='Stop';[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);$ProgressPreference='SilentlyContinue';";

    public static async Task<ProcessResult> RunAsync(string fileName, IEnumerable<string> arguments, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = fileName,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };

        foreach (var argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        try
        {
            using var process = new Process { StartInfo = startInfo };
            if (!process.Start())
            {
                return new ProcessResult(-1, string.Empty, "Không khởi chạy được tiến trình.", false, false);
            }

            var stdoutTask = process.StandardOutput.ReadToEndAsync();
            var stderrTask = process.StandardError.ReadToEndAsync();
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(timeout);
            var timedOut = false;
            try
            {
                await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                timedOut = !cancellationToken.IsCancellationRequested;
                TryKill(process);
                try
                {
                    await process.WaitForExitAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false);
                }
                catch
                {
                    // Best effort reap.
                }

                if (cancellationToken.IsCancellationRequested)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                }
            }

            var stdout = await SafeAwaitAsync(stdoutTask).ConfigureAwait(false);
            var stderr = await SafeAwaitAsync(stderrTask).ConfigureAwait(false);
            var exitCode = timedOut || !process.HasExited ? -1 : process.ExitCode;
            return new ProcessResult(exitCode, stdout, stderr, timedOut, true);
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or IOException)
        {
            return new ProcessResult(-1, string.Empty, ex.Message, false, false);
        }
    }

    public static Task<ProcessResult> RunPowerShellAsync(string script, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        return RunAsync(
            "powershell.exe",
            new[]
            {
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                PowerShellPrelude + script
            },
            timeout,
            cancellationToken);
    }

    private static void TryKill(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch
        {
            // Process may have exited between the check and the kill.
        }
    }

    private static async Task<string> SafeAwaitAsync(Task<string> task)
    {
        try
        {
            return await task.WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false);
        }
        catch
        {
            return task.IsCompletedSuccessfully ? task.Result : string.Empty;
        }
    }
}

/// <summary>Quotes text for safe embedding in single-quoted PowerShell literals.</summary>
public static class PowerShellText
{
    public static string Quote(string? value) => "'" + (value ?? string.Empty).Replace("'", "''") + "'";
}
