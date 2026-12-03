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

using Duende.IdentityModel.Client;
using Etherna.Authentication.Extensions;
using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Etherna.Authentication
{
    public abstract class EthernaOpenIdConnectClientBase(
        IDiscoveryDocumentService discoveryDocumentService,
        ILogger logger)
        : IEthernaOpenIdConnectClient
    {
        // Internal classes.
        //immutable, so a client shared by concurrent callers replaces its cached outcome in one step
        private sealed record UserInfoOutcome(
            string AccessToken,
            IEnumerable<Claim> Claims,
            long? ExpirationTickCount,
            bool IsUserTokenRejected);

        // Fields.
        //shared client: avoids per-call socket allocation. Recycling pooled connections keeps
        //DNS changes visible despite the client living for the whole process. Round-trips
        //are bounded per request by UserInfoTimeout, instead of the client own timeout.
        private static readonly HttpClient userInfoHttpClient = new(
            new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(5) })
        {
            Timeout = Timeout.InfiniteTimeSpan
        };
        private UserInfoOutcome? userInfoOutcome;

        // Properties.
        public IDiscoveryDocumentService DiscoveryDocumentService { get; } = discoveryDocumentService;

        // Internal properties.
        internal virtual TimeSpan UserInfoFailureRetryDelay => TimeSpan.FromMinutes(1);

        //well below the 100s HttpClient default timeout
        internal virtual TimeSpan UserInfoTimeout => TimeSpan.FromSeconds(15);

        // Methods.
        public async Task<string> GetClientIdAsync(CancellationToken cancellationToken = default)
        {
            var claim = (await GetClaimAsync(EthernaClaimTypes.ClientId, cancellationToken).ConfigureAwait(false)).First();
            return claim.Value;
        }

        public async Task<string> GetEtherAddressAsync(CancellationToken cancellationToken = default)
        {
            var claim = (await GetClaimAsync(EthernaClaimTypes.EtherAddress, cancellationToken).ConfigureAwait(false)).First();
            return claim.Value;
        }

        public async Task<string[]> GetEtherPrevAddressesAsync(CancellationToken cancellationToken = default)
        {
            var claim = (await GetClaimAsync(EthernaClaimTypes.EtherPreviousAddresses, cancellationToken).ConfigureAwait(false)).First();
            return JsonSerializer.Deserialize(claim.Value, ClaimJsonSerializerContext.Default.StringArray) ?? [];
        }

        public async Task<string[]> GetRolesAsync(CancellationToken cancellationToken = default)
        {
            var claims = await TryGetClaimAsync(EthernaClaimTypes.Role_Dotnet, cancellationToken).ConfigureAwait(false);
            if (claims.Length == 0)
                claims = await GetClaimAsync(EthernaClaimTypes.Role_IdentityModel, cancellationToken).ConfigureAwait(false);

            return claims.Select(c => c.Value).ToArray();
        }

        public async Task<string> GetUserIdAsync(CancellationToken cancellationToken = default)
        {
            var claim = (await GetClaimAsync(EthernaClaimTypes.UserId, cancellationToken).ConfigureAwait(false)).First();
            return claim.Value;
        }

        public async Task<string> GetUsernameAsync(CancellationToken cancellationToken = default)
        {
            var claim = (await GetClaimAsync(EthernaClaimTypes.Username, cancellationToken).ConfigureAwait(false)).First();
            return claim.Value;
        }

        public Task<bool> HasScopesAsync(params string[] scopes) =>
            HasScopesAsync(scopes, CancellationToken.None);

        public async Task<bool> HasScopesAsync(IEnumerable<string> scopes, CancellationToken cancellationToken)
        {
            var claims = await TryGetClaimAsync(EthernaClaimTypes.Scope, cancellationToken).ConfigureAwait(false);
            return new HashSet<string>(claims.Select(c => c.Value)).IsSupersetOf(scopes);
        }

        public async Task<bool> IsUserTokenRejectedAsync(CancellationToken cancellationToken = default)
        {
            var userInfo = await TryGetUserInfoAsync(cancellationToken).ConfigureAwait(false);
            return userInfo?.IsUserTokenRejected ?? false;
        }

        public async Task<string?> TryGetClientIdAsync(CancellationToken cancellationToken = default)
        {
            var claim = (await TryGetClaimAsync(EthernaClaimTypes.ClientId, cancellationToken).ConfigureAwait(false)).FirstOrDefault();
            return claim?.Value;
        }

        public async Task<string?> TryGetEtherAddressAsync(CancellationToken cancellationToken = default)
        {
            var claim = (await TryGetClaimAsync(EthernaClaimTypes.EtherAddress, cancellationToken).ConfigureAwait(false)).FirstOrDefault();
            return claim?.Value;
        }

        public async Task<string[]?> TryGetEtherPrevAddressesAsync(CancellationToken cancellationToken = default)
        {
            var claim = (await TryGetClaimAsync(EthernaClaimTypes.EtherPreviousAddresses, cancellationToken).ConfigureAwait(false)).FirstOrDefault();
            return claim is null ? null : JsonSerializer.Deserialize(claim.Value, ClaimJsonSerializerContext.Default.StringArray);
        }

        public async Task<string[]?> TryGetRolesAsync(CancellationToken cancellationToken = default)
        {
            var claims = await TryGetClaimAsync(EthernaClaimTypes.Role_Dotnet, cancellationToken).ConfigureAwait(false);
            if (claims.Length == 0)
                claims = await TryGetClaimAsync(EthernaClaimTypes.Role_IdentityModel, cancellationToken).ConfigureAwait(false);

            if (claims.Length == 0)
                return null;
            return claims.Select(c => c.Value).ToArray();
        }

        public async Task<string?> TryGetUserIdAsync(CancellationToken cancellationToken = default)
        {
            var claim = (await TryGetClaimAsync(EthernaClaimTypes.UserId, cancellationToken).ConfigureAwait(false)).FirstOrDefault();
            return claim?.Value;
        }

        public async Task<string?> TryGetUsernameAsync(CancellationToken cancellationToken = default)
        {
            var claim = (await TryGetClaimAsync(EthernaClaimTypes.Username, cancellationToken).ConfigureAwait(false)).FirstOrDefault();
            return claim?.Value;
        }

        // Protected methods.
        protected abstract IEnumerable<Claim> GetCurrentUserClaims();
        protected abstract Task<string> GetUserAccessTokenAsync(CancellationToken cancellationToken);
        protected abstract IEnumerable<Claim> TryGetCurrentUserClaims();
        protected abstract Task<string?> TryGetUserAccessTokenAsync(CancellationToken cancellationToken);

        // Helpers.
        private async Task<Claim[]> GetClaimAsync(string claimType, CancellationToken cancellationToken)
        {
            var claims = await TryGetClaimAsync(claimType, cancellationToken).ConfigureAwait(false);
            if (claims.Length == 0)
                throw new KeyNotFoundException($"Claim type {claimType} not found");
            return claims;
        }

        private async Task<Claim[]> TryGetClaimAsync(string claimType, CancellationToken cancellationToken)
        {
            var claims = TryGetCurrentUserClaims().Where(c => c.Type == claimType).ToArray();
            if (claims.Length != 0)
                return claims;

            var userInfo = await TryGetUserInfoAsync(cancellationToken).ConfigureAwait(false);
            return userInfo?.Claims.Where(c => c.Type == claimType).ToArray() ?? [];
        }

        private async Task<UserInfoOutcome?> TryGetUserInfoAsync(CancellationToken cancellationToken)
        {
            // Machine principals (e.g. from client credentials tokens) have no subject claim, and the
            // userinfo endpoint requires one: all their claims already live in the token, don't search further.
            // The subject can appear as "sub" or mapped to the .NET name identifier, depending on the handler.
            if (!TryGetCurrentUserClaims().Any(c => c.Type is EthernaClaimTypes.UserId or ClaimTypes.NameIdentifier))
                return null;

            var accessToken = await TryGetUserAccessTokenAsync(cancellationToken).ConfigureAwait(false);
            if (accessToken is null)
                return null;

            // A cached outcome holds only for the access token it was obtained with: a client can outlive
            // it (e.g. registered as singleton), through token refreshes, sign outs and new sign ins.
            var cachedOutcome = userInfoOutcome;
            if (cachedOutcome?.AccessToken == accessToken &&
                (cachedOutcome.ExpirationTickCount is null || Environment.TickCount64 < cachedOutcome.ExpirationTickCount))
                return cachedOutcome;

            // Get discovery document.
            var discoveryDoc = await DiscoveryDocumentService.GetDiscoveryDocumentAsync(cancellationToken).ConfigureAwait(false);

            // Get user info.
            using var userInfoRequest = new UserInfoRequest
            {
                Address = discoveryDoc.UserInfoEndpoint,
                Token = accessToken
            };
            using var requestCancellationSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            requestCancellationSource.CancelAfter(UserInfoTimeout);
            UserInfoResponse response;
            try
            {
                response = await userInfoHttpClient.GetUserInfoAsync(userInfoRequest, requestCancellationSource.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException e) when (!cancellationToken.IsCancellationRequested)
            {
                // The timeout is the only failure not answered as an error response. A cancellation of the
                // caller instead ends the lookup, and says nothing about the endpoint: nothing is cached.
                response = ProtocolResponse.FromException<UserInfoResponse>(e);
            }

            if (response.IsError)
                logger.UserInfoRequestFailed(response.ErrorType, response.Error, response.Exception);

            // Cache the outcome. An error response carries no claims, and a failed request not even
            // the empty set: cache any error as no claims, so the endpoint isn't asked at every claim.
            // A failed request and a server error tell nothing about the token, and may not happen again:
            // they expire, while any other outcome holds as long as the token.
            var isTransientFailure = response.ErrorType is ResponseErrorType.Exception ||
                                     response.HttpStatusCode >= HttpStatusCode.InternalServerError;
            return userInfoOutcome = new UserInfoOutcome(
                accessToken,
                response.IsError ? [] : response.Claims,
                isTransientFailure ? Environment.TickCount64 + (long)UserInfoFailureRetryDelay.TotalMilliseconds : null,
                response.HttpStatusCode == HttpStatusCode.Unauthorized);
        }
    }
}
