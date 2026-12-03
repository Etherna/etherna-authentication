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

using Duende.AccessTokenManagement;
using Duende.AccessTokenManagement.OpenIdConnect;
using Microsoft.Extensions.Logging.Abstractions;
using System;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace Etherna.Authentication.Native
{
    public class EthernaOpenIdConnectClientTest
    {
        // Internal classes.
        public sealed class ManagedLookupEnteredException : Exception;

        private sealed class RecordingUserTokenManager : IUserTokenManager
        {
            public CancellationToken ReceivedCancellationToken { get; private set; }

            // The token is not under test, only the cancellation token the lookup receives: record it and
            // interrupt the test there.
            public Task<TokenResult<UserToken>> GetAccessTokenAsync(
                ClaimsPrincipal user,
                UserTokenRequestParameters? parameters = null,
                CancellationToken ct = default)
            {
                ReceivedCancellationToken = ct;
                throw new ManagedLookupEnteredException();
            }

            public Task RevokeRefreshTokenAsync(
                ClaimsPrincipal user,
                UserTokenRequestParameters? parameters = null,
                CancellationToken ct = default) =>
                throw new NotSupportedException();
        }

        private sealed class SignedInService : IEthernaSignInService
        {
            public string? CurrentAuthenticationSchemeName => EthernaNativeDefaults.CodeAuthenticationScheme;
            public ClaimsPrincipal? CurrentUser { get; } = new(new ClaimsIdentity([new Claim("sub", "testUserId")], "test"));
            public bool IsAuthenticated => true;

            public Task SaveSessionAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
            public Task SignInAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
            public Task SignInAsync(string apiKey, CancellationToken cancellationToken = default) => throw new NotSupportedException();
            public Task<bool> SignOutAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
            public Task<bool> TryRestoreSessionAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
        }

        // Tests.
        [Fact]
        public async Task TryGetClaimPassesCancellationTokenToTokenManager()
        {
            // The claim is not in the principal: the client looks it up on the userinfo endpoint, with the
            // access token of the signed in user.
            var userTokenManager = new RecordingUserTokenManager();
            var client = new EthernaOpenIdConnectClient(
                new DiscoveryDocumentService("https://sso.example.com"),
                new SignedInService(),
                NullLogger<EthernaOpenIdConnectClient>.Instance,
                userTokenManager);
            using var cancellationTokenSource = new CancellationTokenSource();

            await Assert.ThrowsAsync<ManagedLookupEnteredException>(() =>
                client.TryGetEtherAddressAsync(cancellationTokenSource.Token));

            Assert.Equal(cancellationTokenSource.Token, userTokenManager.ReceivedCancellationToken);
        }
    }
}
