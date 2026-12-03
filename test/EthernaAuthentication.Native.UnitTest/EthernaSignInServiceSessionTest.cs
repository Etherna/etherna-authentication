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

using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.DependencyInjection;
using System;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Threading.Tasks;
using Xunit;

namespace Etherna.Authentication.Native
{
    // Each service provider stands for a process of the application: they share the session file only.
    public sealed class EthernaSignInServiceSessionTest : IAsyncLifetime
    {
        // Consts.
        private const string ApiKey = FakeSsoServer.UserId + ".secret";
        private const string CodeClientId = "codeClientId";
        private const string HttpClientName = "api";

        // Fields.
        private readonly DirectoryInfo sessionDirectory = Directory.CreateTempSubdirectory();
        private readonly string sessionFilePath;
        private FakeSsoServer ssoServer = null!;

        // Constructor.
        public EthernaSignInServiceSessionTest()
        {
            sessionFilePath = Path.Combine(sessionDirectory.FullName, "app", "session.json");
        }

        // Lifetime.
        public async Task DisposeAsync()
        {
            await ssoServer.DisposeAsync();
            sessionDirectory.Delete(recursive: true);
        }

        public async Task InitializeAsync() =>
            ssoServer = await FakeSsoServer.StartAsync();

        // Tests.
        [Fact]
        public async Task ProcessesSharingSessionRefreshItOnce()
        {
            ssoServer.AccessTokenLifetimeSeconds = 30; //within the minute before expiration, when tokens are refreshed
            ssoServer.RefreshDelay = TimeSpan.FromMilliseconds(300);
            await using var firstProcess = BuildProcess();
            await using var secondProcess = BuildProcess();
            await SignInAndSaveAsync(firstProcess);
            Assert.True(await GetSignInService(secondProcess).TryRestoreSessionAsync());

            var authorizations = await Task.WhenAll(CallApiAsync(firstProcess), CallApiAsync(secondProcess));

            //the second process waits for the refresh of the first, and takes its tokens
            Assert.Equal(1, ssoServer.Refreshes);
            Assert.Equal(authorizations[0], authorizations[1]);
            Assert.True(ssoServer.IsRefreshTokenLive(await ReadSavedRefreshTokenAsync()));
        }

        [Fact]
        public async Task RefreshOfRestoredSessionIsSaved()
        {
            ssoServer.AccessTokenLifetimeSeconds = 30;
            await using var firstProcess = BuildProcess();
            await SignInAndSaveAsync(firstProcess);
            var signInRefreshToken = await ReadSavedRefreshTokenAsync();
            await using var secondProcess = BuildProcess();
            Assert.True(await GetSignInService(secondProcess).TryRestoreSessionAsync());

            await CallApiAsync(secondProcess);

            var refreshedRefreshToken = await ReadSavedRefreshTokenAsync();
            Assert.Equal(1, ssoServer.Refreshes);
            Assert.NotEqual(signInRefreshToken, refreshedRefreshToken);
            Assert.True(ssoServer.IsRefreshTokenLive(refreshedRefreshToken));
        }

        [Fact]
        public async Task SaveSessionThrowsWhenNoUserIsSignedIn()
        {
            await using var process = BuildProcess();

            await Assert.ThrowsAsync<InvalidOperationException>(() => GetSignInService(process).SaveSessionAsync());
        }

        [Fact]
        public async Task SaveSessionThrowsWithoutSessionFile()
        {
            await using var process = BuildProcess(sessionFilePath: null);
            await GetSignInService(process).SignInAsync(ApiKey);

            await Assert.ThrowsAsync<InvalidOperationException>(() => GetSignInService(process).SaveSessionAsync());
        }

        [Fact]
        public async Task SaveSessionWritesFileReadableByOwnerOnly()
        {
            await using var process = BuildProcess();

            await SignInAndSaveAsync(process);

            Assert.True(File.Exists(sessionFilePath));
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(sessionFilePath));
                Assert.Equal(
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute,
                    File.GetUnixFileMode(Path.GetDirectoryName(sessionFilePath)!));
            }
        }

        [Fact]
        public async Task SessionEndsWhenRefreshIsRefused()
        {
            ssoServer.AccessTokenLifetimeSeconds = 30;
            await using var process = BuildProcess();
            await SignInAndSaveAsync(process);
            await using var restoringProcess = BuildProcess();
            Assert.True(await GetSignInService(restoringProcess).TryRestoreSessionAsync());
            ssoServer.RefusesRefreshes = true;

            await Assert.ThrowsAsync<EthernaSessionEndedException>(() => CallApiAsync(restoringProcess));

            //the saved session can't be refreshed anymore
            Assert.False(File.Exists(sessionFilePath));
        }

        [Fact]
        public async Task SessionEndsWhenSignedOutByAnotherProcess()
        {
            await using var firstProcess = BuildProcess();
            await using var secondProcess = BuildProcess();
            await SignInAndSaveAsync(firstProcess);
            Assert.True(await GetSignInService(secondProcess).TryRestoreSessionAsync());

            await GetSignInService(firstProcess).SignOutAsync();

            await Assert.ThrowsAsync<EthernaSessionEndedException>(() => CallApiAsync(secondProcess));
        }

        [Fact]
        public async Task SessionStaysInMemoryUntilSaved()
        {
            await using var process = BuildProcess();

            await GetSignInService(process).SignInAsync(ApiKey);
            await CallApiAsync(process);

            Assert.False(File.Exists(sessionFilePath));
        }

        [Fact]
        public async Task SignInAfterRestoreLeavesSavedSession()
        {
            await using var firstProcess = BuildProcess();
            await SignInAndSaveAsync(firstProcess);
            var savedSession = await File.ReadAllTextAsync(sessionFilePath);
            ssoServer.AccessTokenLifetimeSeconds = 30;
            await using var secondProcess = BuildProcess();
            var signInService = GetSignInService(secondProcess);
            Assert.True(await signInService.TryRestoreSessionAsync());

            await signInService.SignInAsync(ApiKey);
            await CallApiAsync(secondProcess);

            //the new session is refreshed in memory
            Assert.Equal(1, ssoServer.Refreshes);
            Assert.Equal(savedSession, await File.ReadAllTextAsync(sessionFilePath));
        }

        [Fact]
        public async Task SignOutRevokesRefreshTokenAndDeletesSavedSession()
        {
            await using var process = BuildProcess();
            await SignInAndSaveAsync(process);
            var refreshToken = await ReadSavedRefreshTokenAsync();
            var signInService = GetSignInService(process);

            var revoked = await signInService.SignOutAsync();

            Assert.True(revoked);
            Assert.Equal((EthernaNativeDefaults.ApiKeyClientId, refreshToken), Assert.Single(ssoServer.Revocations));
            Assert.False(ssoServer.IsRefreshTokenLive(refreshToken));
            Assert.False(File.Exists(sessionFilePath));
            Assert.False(signInService.IsAuthenticated);
            Assert.Null(signInService.CurrentAuthenticationSchemeName);
        }

        [Fact]
        public async Task SignOutSignsOutLocallyWhenRevocationFails()
        {
            await using var process = BuildProcess();
            await SignInAndSaveAsync(process);
            ssoServer.RevocationFails = true;
            var signInService = GetSignInService(process);

            var revoked = await signInService.SignOutAsync();

            Assert.False(revoked);
            Assert.Single(ssoServer.Revocations);
            Assert.False(File.Exists(sessionFilePath));
            Assert.False(signInService.IsAuthenticated);
        }

        [Fact]
        public async Task TryRestoreSessionRestoresSignedInUser()
        {
            await using var firstProcess = BuildProcess();
            await SignInAndSaveAsync(firstProcess);
            await using var secondProcess = BuildProcess();
            var signInService = GetSignInService(secondProcess);

            var restored = await signInService.TryRestoreSessionAsync();

            Assert.True(restored);
            Assert.True(signInService.CurrentUser!.Identity!.IsAuthenticated);
            Assert.Equal(EthernaNativeDefaults.ApiKeyAuthenticationScheme, signInService.CurrentAuthenticationSchemeName);
            Assert.Equal(FakeSsoServer.UserId, signInService.CurrentUser.FindFirst("sub")?.Value);
            Assert.Equal(
                GetSignInService(firstProcess).CurrentUser!.Claims.Select(c => (c.Type, c.Value)),
                signInService.CurrentUser.Claims.Select(c => (c.Type, c.Value)));
            Assert.Equal(await CallApiAsync(firstProcess), await CallApiAsync(secondProcess));
        }

        [Fact]
        public async Task TryRestoreSessionReturnsFalseForAnotherAuthority()
        {
            await using var firstProcess = BuildProcess();
            await SignInAndSaveAsync(firstProcess);
            await using var secondProcess = BuildProcess(authority: "http://127.0.0.1:1/");

            Assert.False(await GetSignInService(secondProcess).TryRestoreSessionAsync());
        }

        [Fact]
        public async Task TryRestoreSessionReturnsFalseForAnotherClient()
        {
            await using var firstProcess = BuildProcess();
            await SignInAndSaveAsync(firstProcess);
            await using var secondProcess = BuildProcess(configureServices: services =>
                services.Configure<OpenIdConnectOptions>(
                    EthernaNativeDefaults.ApiKeyAuthenticationScheme,
                    options => options.ClientId = "anotherClientId"));

            Assert.False(await GetSignInService(secondProcess).TryRestoreSessionAsync());
        }

        [Fact]
        public async Task TryRestoreSessionReturnsFalseWithoutSavedSession()
        {
            await using var process = BuildProcess();
            await using var processWithoutSessionFile = BuildProcess(sessionFilePath: null);

            Assert.False(await GetSignInService(process).TryRestoreSessionAsync());
            Assert.False(await GetSignInService(processWithoutSessionFile).TryRestoreSessionAsync());
        }

        // Helpers.
        private ServiceProvider BuildProcess(
            string? authority = null,
            Action<IServiceCollection>? configureServices = null,
            string? sessionFilePath = "")
        {
            authority ??= ssoServer.Authority;

            var services = new ServiceCollection();
            services.AddEthernaOidcClient(
                authority,
                CodeClientId,
                null,
                11420,
                [],
                HttpClientName,
                httpClient => httpClient.BaseAddress = new Uri(authority));
            services.ConfigureAll<OpenIdConnectOptions>(options => options.RequireHttpsMetadata = false); //the SSO server is plain http
            services.Configure<EthernaSignInServiceOptions>(options =>
                options.SessionFilePath = sessionFilePath == "" ? this.sessionFilePath : sessionFilePath);
            configureServices?.Invoke(services);
            return services.BuildServiceProvider();
        }

        private static async Task<string> CallApiAsync(ServiceProvider process)
        {
            using var httpClient = process.GetRequiredService<IHttpClientFactory>().CreateClient(HttpClientName);
            return await httpClient.GetStringAsync(new Uri("api/echo", UriKind.Relative));
        }

        private static IEthernaSignInService GetSignInService(ServiceProvider process) =>
            process.GetRequiredService<IEthernaSignInService>();

        private async Task<string> ReadSavedRefreshTokenAsync()
        {
            using var session = JsonDocument.Parse(await File.ReadAllTextAsync(sessionFilePath));
            return session.RootElement.GetProperty("refreshToken").GetString()!;
        }

        private static async Task SignInAndSaveAsync(ServiceProvider process)
        {
            var signInService = GetSignInService(process);
            await signInService.SignInAsync(ApiKey);
            await signInService.SaveSessionAsync();
        }
    }
}
