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
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace Etherna.Authentication.Native.CodeFlow
{
    public class SystemBrowserTest
    {
        // Consts.
        private const string StartUrl = "https://sso.etherna.io/connect/authorize?client_id=test&scope=openid";

        // Fields.
        //bounds the tests that would otherwise wait for the default sign in timeout
        private static readonly TimeSpan TestTimeout = TimeSpan.FromSeconds(30);

        // Tests.
        [Fact]
        public async Task InvokeAsyncFreesPortWhenCancelled()
        {
            // A sign in cancelled can be started again at once, on the same fixed port (see EAUTH-46).
            var browser = new SystemBrowser(openBrowser: _ => null);
            using var cancellationTokenSource = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                browser.InvokeAsync(
                    new BrowserOptions(StartUrl, $"http://127.0.0.1:{browser.Port}"),
                    cancellationTokenSource.Token).WaitAsync(TestTimeout));

            //binding the port fails while the listener of the callback still holds it
            using var listener = new TcpListener(IPAddress.Loopback, browser.Port);
            listener.Start();
        }

        [Fact]
        public async Task InvokeAsyncInvokesSignInUrlCallbackBeforeOpeningBrowser()
        {
            var browserOpened = false;
            string? callbackUrl = null;
            var browserOpenedAtCallback = true;
            var browser = new SystemBrowser(
                signInUrlCallback: url =>
                {
                    callbackUrl = url;
                    browserOpenedAtCallback = browserOpened;
                },
                openBrowser: _ =>
                {
                    browserOpened = true;
                    return null;
                });

            var invokeTask = browser.InvokeAsync(
                new BrowserOptions(StartUrl, $"http://127.0.0.1:{browser.Port}"),
                CancellationToken.None);

            using var httpClient = new HttpClient();
            await httpClient.GetAsync(new Uri($"http://127.0.0.1:{browser.Port}/?code=xyz"));
            await invokeTask.WaitAsync(TestTimeout);

            Assert.Equal(StartUrl, callbackUrl);
            Assert.False(browserOpenedAtCallback);
        }

        [Fact]
        public async Task InvokeAsyncKeepsWaitingAfterBrowserOpenerSucceeds()
        {
            // Openers like gio, kde-open and macOS open hand the url to the browser and exit with success.
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
                return;

            var browser = new SystemBrowser(openBrowser: _ =>
            {
                var opener = Process.Start("true");
                opener.WaitForExit();
                return opener;
            });

            var invokeTask = browser.InvokeAsync(
                new BrowserOptions(StartUrl, $"http://127.0.0.1:{browser.Port}"),
                CancellationToken.None);

            using var httpClient = new HttpClient();
            await httpClient.GetAsync(new Uri($"http://127.0.0.1:{browser.Port}/?code=xyz"));
            var result = await invokeTask.WaitAsync(TestTimeout);

            Assert.Equal(BrowserResultType.Success, result.ResultType);
            Assert.Equal("?code=xyz", result.Response);
        }

        [Fact]
        public async Task InvokeAsyncKeepsWaitingWhileBrowserOpenerRuns()
        {
            // An opener can run as long as the browser it starts, like xdg-open without a desktop environment.
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
                return;

            var openerId = 0;
            var browser = new SystemBrowser(openBrowser: _ =>
            {
                var opener = Process.Start("sleep", "60");
                openerId = opener.Id;
                return opener;
            });
            try
            {
                var invokeTask = browser.InvokeAsync(
                    new BrowserOptions(StartUrl, $"http://127.0.0.1:{browser.Port}"),
                    CancellationToken.None);

                using var httpClient = new HttpClient();
                await httpClient.GetAsync(new Uri($"http://127.0.0.1:{browser.Port}/?code=xyz"));
                var result = await invokeTask.WaitAsync(TestTimeout);

                Assert.Equal(BrowserResultType.Success, result.ResultType);
            }
            finally
            {
                //the browser disposes its handle of the opener, which keeps running
                if (openerId != 0)
                {
                    using var opener = Process.GetProcessById(openerId);
                    opener.Kill();
                }
            }
        }

        [Fact]
        public async Task InvokeAsyncLeavesNoFaultedWaitWhenBrowserOpenerFails()
        {
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
                return;

            var unobservedTimeouts = 0;
            void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
            {
                if (e.Exception.InnerExceptions.Any(ex => ex is TimeoutException))
                    Interlocked.Increment(ref unobservedTimeouts);
            }

            TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;
            try
            {
                var browser = new SystemBrowser(
                    signInTimeout: TimeSpan.FromMilliseconds(100),
                    openBrowser: _ =>
                    {
                        var opener = Process.Start("false");
                        opener.WaitForExit();
                        return opener;
                    });

                var result = await browser.InvokeAsync(
                    new BrowserOptions(StartUrl, $"http://127.0.0.1:{browser.Port}"),
                    CancellationToken.None).WaitAsync(TestTimeout);
                Assert.Equal(BrowserResultType.UnknownError, result.ResultType);

                //let the sign in timeout elapse, then finalize the tasks left behind
                await Task.Delay(500);
                GC.Collect();
                GC.WaitForPendingFinalizers();
                GC.Collect();

                Assert.Equal(0, unobservedTimeouts);
            }
            finally
            {
                TaskScheduler.UnobservedTaskException -= OnUnobservedTaskException;
            }
        }

        [Fact]
        public async Task InvokeAsyncLeavesSignalsToProcess()
        {
            // A termination signal ends the process while the sign in waits, as it does without a sign in
            // (see EAUTH-43). SIGTERM, because a non interactive shell can start the tests ignoring SIGINT.
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
                return;

            using var process = Process.Start(new ProcessStartInfo("dotnet")
            {
                ArgumentList = { typeof(Program).Assembly.Location, Program.WaitSignInCommand },
                RedirectStandardOutput = true
            })!;
            try
            {
                Assert.Equal(Program.ReadyLine, await process.StandardOutput.ReadLineAsync().WaitAsync(TestTimeout));

                using (var kill = Process.Start("kill", ["-TERM", process.Id.ToString(CultureInfo.InvariantCulture)]))
                    await kill.WaitForExitAsync();

                Assert.True(process.WaitForExit(TimeSpan.FromSeconds(10)), "The process ignored SIGTERM.");
                Assert.Equal(128 + 15, process.ExitCode);
            }
            finally
            {
                if (!process.HasExited)
                    process.Kill();
            }
        }

        [Fact]
        public async Task InvokeAsyncReturnsBrandedDefaultSuccessPageToBrowser()
        {
            var browser = new SystemBrowser(openBrowser: _ => null);

            var invokeTask = browser.InvokeAsync(
                new BrowserOptions(StartUrl, $"http://127.0.0.1:{browser.Port}"),
                CancellationToken.None);

            using var httpClient = new HttpClient();
            var callbackResponse = await httpClient.GetAsync(new Uri($"http://127.0.0.1:{browser.Port}/?code=xyz"));
            await invokeTask;

            var content = await callbackResponse.Content.ReadAsStringAsync();
            Assert.Equal("text/html", callbackResponse.Content.Headers.ContentType?.MediaType);
            Assert.Equal("utf-8", callbackResponse.Content.Headers.ContentType?.CharSet);
            Assert.StartsWith("<!DOCTYPE html>", content, StringComparison.Ordinal);
            Assert.Contains("aria-label=\"etherna\"", content, StringComparison.Ordinal);
            Assert.Contains("You are signed in", content, StringComparison.Ordinal);
        }

        [Fact]
        public async Task InvokeAsyncReturnsCustomSuccessResponseToBrowser()
        {
            var browser = new SystemBrowser(
                customSuccessContentType: "text/plain",
                customSuccessResponse: "Sign in completed.",
                openBrowser: _ => null);

            var invokeTask = browser.InvokeAsync(
                new BrowserOptions(StartUrl, $"http://127.0.0.1:{browser.Port}"),
                CancellationToken.None);

            using var httpClient = new HttpClient();
            var callbackResponse = await httpClient.GetAsync(new Uri($"http://127.0.0.1:{browser.Port}/?code=xyz"));
            await invokeTask;

            Assert.Equal("text/plain", callbackResponse.Content.Headers.ContentType?.MediaType);
            Assert.Equal("Sign in completed.", await callbackResponse.Content.ReadAsStringAsync());
        }

        [Fact]
        public async Task InvokeAsyncReturnsErrorResultWhenBrowserFailsToOpen()
        {
            // Simulate an environment where no browser can be opened, like a headless linux (see EAUTH-17).
            var browser = new SystemBrowser(
                openBrowser: _ => throw new Win32Exception("No such file or directory"));

            var result = await browser.InvokeAsync(
                new BrowserOptions(StartUrl, $"http://127.0.0.1:{browser.Port}"),
                CancellationToken.None);

            Assert.Equal(BrowserResultType.UnknownError, result.ResultType);
            Assert.Contains("Failed to open the system browser", result.Error, StringComparison.Ordinal);
            Assert.Contains("sign in with an API key", result.Error, StringComparison.Ordinal);
        }

        [Fact]
        public async Task InvokeAsyncReturnsErrorResultWhenBrowserOpenerFails()
        {
            // Reproduce xdg-open finding no browser, as without a graphical session: it starts, writes its
            // errors and exits with an error code (see EAUTH-42).
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
                return;

            await WithFakeUrlHandlerAsync(
                """
                echo "/usr/bin/xdg-open: line 757: kfmclient: command not found" >&2
                exit 3
                """,
                async () =>
                {
                    var browser = new SystemBrowser();

                    var result = await browser.InvokeAsync(
                        new BrowserOptions(StartUrl, $"http://127.0.0.1:{browser.Port}"),
                        CancellationToken.None).WaitAsync(TestTimeout);

                    Assert.Equal(BrowserResultType.UnknownError, result.ResultType);
                    Assert.Contains(
                        "Failed to open the system browser: the browser opener exited with code 3.",
                        result.Error,
                        StringComparison.Ordinal);
                    Assert.Contains("sign in with an API key", result.Error, StringComparison.Ordinal);
                });
        }

        [Fact]
        public async Task InvokeAsyncReturnsSuccessWhenCallbackIsReceived()
        {
            string? openedUrl = null;
            var browser = new SystemBrowser(openBrowser: url =>
            {
                openedUrl = url;
                return null;
            });

            // The listener is already started when InvokeAsync returns its task.
            var invokeTask = browser.InvokeAsync(
                new BrowserOptions(StartUrl, $"http://127.0.0.1:{browser.Port}"),
                CancellationToken.None);

            //simulate the user completing sign in on the browser
            using var httpClient = new HttpClient();
            var callbackResponse = await httpClient.GetAsync(new Uri($"http://127.0.0.1:{browser.Port}/?code=xyz&state=abc"));
            var result = await invokeTask;

            Assert.Equal(StartUrl, openedUrl);
            Assert.Equal(HttpStatusCode.OK, callbackResponse.StatusCode);
            Assert.Equal(BrowserResultType.Success, result.ResultType);
            Assert.Equal("?code=xyz&state=abc", result.Response);
        }

        [Fact]
        public async Task InvokeAsyncReturnsTimeoutResultWhenSignInIsNotCompleted()
        {
            var browser = new SystemBrowser(
                signInTimeout: TimeSpan.FromMilliseconds(200),
                openBrowser: _ => null);

            var result = await browser.InvokeAsync(
                new BrowserOptions(StartUrl, $"http://127.0.0.1:{browser.Port}"),
                CancellationToken.None).WaitAsync(TestTimeout);

            Assert.Equal(BrowserResultType.Timeout, result.ResultType);
            Assert.Contains("The sign in was not completed in the browser within", result.Error, StringComparison.Ordinal);
            Assert.Contains("sign in with an API key", result.Error, StringComparison.Ordinal);
        }

        [Fact]
        public async Task InvokeAsyncThrowsWhenCancelled()
        {
            var browser = new SystemBrowser(openBrowser: _ => null);
            using var cancellationTokenSource = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                browser.InvokeAsync(
                    new BrowserOptions(StartUrl, $"http://127.0.0.1:{browser.Port}"),
                    cancellationTokenSource.Token).WaitAsync(TestTimeout));
        }

        [Fact]
        public async Task OpenBrowserOpensUrlWithSystemUrlHandler()
        {
            // Verifiable without a gui only on linux, where the system url handler is xdg-open.
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
                return;

            var captureDir = Directory.CreateTempSubdirectory();
            var capturePath = Path.Combine(captureDir.FullName, "opened-url");
            try
            {
                await WithFakeUrlHandlerAsync(
                    $"echo \"$1\" > \"{capturePath}\"",
                    async () =>
                    {
                        using var opener = SystemBrowser.OpenBrowser(StartUrl);

                        //the handler process runs detached, wait for it to write the url
                        var timeout = DateTime.UtcNow.AddSeconds(10);
                        while (!File.Exists(capturePath) && DateTime.UtcNow < timeout)
                            await Task.Delay(50);

                        Assert.True(File.Exists(capturePath), "The system url handler has not been invoked.");
                        Assert.Equal(StartUrl, (await File.ReadAllTextAsync(capturePath)).Trim());
                    });
            }
            finally
            {
                captureDir.Delete(recursive: true);
            }
        }

        // Helpers.
        [SupportedOSPlatform("linux")]
        private static async Task WithFakeUrlHandlerAsync(string script, Func<Task> action)
        {
            var handlerDir = Directory.CreateTempSubdirectory();
            var handlerPath = Path.Combine(handlerDir.FullName, "xdg-open");
            await File.WriteAllTextAsync(handlerPath, $"#!/bin/sh\n{script}\n");
            File.SetUnixFileMode(handlerPath, UnixFileMode.UserExecute | UnixFileMode.UserRead | UnixFileMode.UserWrite);

            var originalPath = Environment.GetEnvironmentVariable("PATH");
            try
            {
                //resolve the fake handler before any real one
                Environment.SetEnvironmentVariable("PATH", handlerDir.FullName + Path.PathSeparator + originalPath);
                await action();
            }
            finally
            {
                Environment.SetEnvironmentVariable("PATH", originalPath);
                handlerDir.Delete(recursive: true);
            }
        }
    }
}
