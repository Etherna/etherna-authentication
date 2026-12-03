// Copyright 2021-present Etherna SA
// This file is part of EthernaAuthentication.
//
// EthernaAuthentication is free software: you can redistribute it and/or modify it under the terms of the
// GNU Lesser General Public License as published by the Free Software Foundation,
// either version 3 of the License, or (at your option) any later version.
//
// EthernaAuthentication is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
// See the GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License along with EthernaAuthentication.
// If not, see <https://www.gnu.org/licenses/>.

using Duende.IdentityModel.OidcClient.Browser;
using System;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace Etherna.Authentication.Native.CodeFlow
{
    internal sealed class SystemBrowser(
        int? port = null,
        string? path = null,
        string? customFailureContentType = null,
        string? customFailureResponse = null,
        string? customSuccessContentType = null,
        string? customSuccessResponse = null,
        TimeSpan? signInTimeout = null,
        Action<string>? signInUrlCallback = null,
        Func<string, Process?>? openBrowser = null)
        : IBrowser
    {
        // Consts.
        private const string NoBrowserAdvice =
            "If a browser is not available in this environment, sign in with an API key instead.";

        // Fields.
        public static readonly TimeSpan DefaultSignInTimeout = TimeSpan.FromMinutes(5);
        private readonly Func<string, Process?> openBrowser = openBrowser ?? OpenBrowser;
        private readonly TimeSpan signInTimeout = signInTimeout ?? DefaultSignInTimeout;

        // Properties.
        public int Port { get; } = port ?? GetRandomUnusedPort();

        // Methods.
        public async Task<BrowserResult> InvokeAsync(BrowserOptions options, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(options);

            using var listener = new LoopbackHttpListener(
                Port,
                path,
                customFailureContentType,
                customFailureResponse,
                customSuccessContentType,
                customSuccessResponse);

            signInUrlCallback?.Invoke(options.StartUrl);

#pragma warning disable CA1031 // Do not catch general exception types
            Process? opener;
            try
            {
                opener = openBrowser(options.StartUrl);
            }
            catch (Exception ex)
            {
                return BuildOpenBrowserFailure(ex.Message);
            }

            using (opener)
            {
                using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                var callbackTask = listener.WaitForCallbackAsync(signInTimeout, waitCts.Token);
                try
                {
                    // The opener can live as long as the browser it starts (xdg-open starts it in the foreground
                    // when no desktop environment is detected), so it is watched for the whole wait, not for a
                    // fixed time: an exit with an error code means no browser shows the sign in page.
                    if (opener is not null)
                    {
                        var openerExitTask = opener.WaitForExitAsync(waitCts.Token);
                        await Task.WhenAny(callbackTask, openerExitTask).ConfigureAwait(false);

                        if (!callbackTask.IsCompleted &&
                            openerExitTask.IsCompletedSuccessfully &&
                            opener.ExitCode != 0)
                            return BuildOpenBrowserFailure($"the browser opener exited with code {opener.ExitCode}");
                    }

                    var result = await callbackTask.ConfigureAwait(false);
                    if (string.IsNullOrWhiteSpace(result))
                        return new BrowserResult { ResultType = BrowserResultType.UnknownError, Error = "Empty response." };

                    return new BrowserResult { Response = result, ResultType = BrowserResultType.Success };
                }
                catch (TimeoutException)
                {
                    return new BrowserResult
                    {
                        ResultType = BrowserResultType.Timeout,
                        Error = $"The sign in was not completed in the browser within {signInTimeout.TotalSeconds} seconds. {NoBrowserAdvice}"
                    };
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    return new BrowserResult { ResultType = BrowserResultType.UnknownError, Error = ex.Message };
                }
                finally
                {
                    //ends the wait left pending by an early return, and the watch of an opener still running
                    await waitCts.CancelAsync().ConfigureAwait(false);
                }
            }
#pragma warning restore CA1031 // Do not catch general exception types
        }

        // Static methods.
        public static Process? OpenBrowser(string url) =>
            Process.Start(new ProcessStartInfo(url)
            {
                //required to open a url with the OS default browser (cmd on Windows, xdg-open on Linux, open on macOS)
                UseShellExecute = true
            });

        // Helpers.
        private static BrowserResult BuildOpenBrowserFailure(string reason) =>
            new()
            {
                ResultType = BrowserResultType.UnknownError,
                Error = $"Failed to open the system browser: {reason}. {NoBrowserAdvice}"
            };

        private static int GetRandomUnusedPort()
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            listener.Stop();

#if NET8_0_OR_GREATER
            listener.Dispose();
#endif
            return port;
        }
    }
}
