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
using Duende.IdentityModel;
using Duende.IdentityModel.Client;
using Etherna.Authentication.Native.CodeFlow;
using Etherna.Authentication.Native.Extensions;
using Etherna.Authentication.Native.PasswordFlow;
using Etherna.Authentication.Native.Session;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using System;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;

namespace Etherna.Authentication.Native
{
    public sealed class EthernaSignInService(
        IEthernaApiKeySignInService apiKeySignInService,
        IEthernaCodeSignInService codeSignInService,
        ILogger<EthernaSignInService> logger,
        IOpenIdConnectConfigurationService openIdConnectConfigurationService,
        IOptionsMonitor<OpenIdConnectOptions> openIdConnectOptionsMonitor,
        IOptions<EthernaSignInServiceOptions> options,
        LocalUserTokenStore userTokenStore)
        : IEthernaSignInService, IUserAccessor
    {
        // Fields.
        private readonly SessionFile? sessionFile =
            options.Value.SessionFilePath is { } sessionFilePath ? new SessionFile(sessionFilePath) : null;

        // Properties.
        public string? CurrentAuthenticationSchemeName { get; private set; }
        public ClaimsPrincipal? CurrentUser { get; private set; }
        public bool IsAuthenticated => CurrentUser is not null;

        // Methods.
        public Task<ClaimsPrincipal> GetCurrentUserAsync(CancellationToken ct = new()) =>
            Task.FromResult(CurrentUser ?? new ClaimsPrincipal());

        public async Task SaveSessionAsync(CancellationToken cancellationToken = default)
        {
            if (sessionFile is null)
                throw new InvalidOperationException(
                    $"No session file is configured: set {nameof(EthernaSignInServiceOptions)}.{nameof(EthernaSignInServiceOptions.SessionFilePath)}");
            if (CurrentUser is null || CurrentAuthenticationSchemeName is null)
                throw new InvalidOperationException("No user is signed in");

            //a session already saved, or restored, is kept in the file at every refresh
            if (userTokenStore.AttachedSession is not null)
                return;

            var tokenResult = await userTokenStore.GetTokenAsync(CurrentUser, ct: cancellationToken).ConfigureAwait(false);
            if (!tokenResult.Succeeded || tokenResult.Token.TokenForSpecifiedParameters is null)
                throw new InvalidOperationException("The current session has no tokens to save");

            var data = SessionFileData.FromSession(
                Guid.NewGuid().ToString("N"),
                openIdConnectOptionsMonitor.Get(CurrentAuthenticationSchemeName).Authority ??
                    throw new InvalidOperationException("The authority of the signed in flow is not configured"),
                CurrentAuthenticationSchemeName,
                CurrentUser,
                tokenResult.Token.TokenForSpecifiedParameters);
            await sessionFile.RunLockedAsync(
                () => sessionFile.WriteAsync(data, cancellationToken),
                cancellationToken).ConfigureAwait(false);

            userTokenStore.AttachedSession = new AttachedSession(sessionFile, data.SessionId);
        }

        public async Task SignInAsync(CancellationToken cancellationToken = default)
        {
            var user = await codeSignInService.SignInAsync(cancellationToken).ConfigureAwait(false);
            StartSession(user, codeSignInService.AuthenticationSchemeName);
        }

        public async Task SignInAsync(string apiKey, CancellationToken cancellationToken = default)
        {
            var user = await apiKeySignInService.SignInAsync(apiKey, cancellationToken).ConfigureAwait(false);
            StartSession(user, apiKeySignInService.AuthenticationSchemeName);
        }

        public async Task<bool> SignOutAsync(CancellationToken cancellationToken = default)
        {
            if (CurrentUser is null || CurrentAuthenticationSchemeName is null)
                return false;
            var user = CurrentUser;
            var authenticationSchemeName = CurrentAuthenticationSchemeName;

            // The session ends here first, whether the SSO server can be reached or not.
            string? refreshToken;
            if (userTokenStore.AttachedSession is { } session)
            {
                refreshToken = await session.File.RunLockedAsync(
                    async () =>
                    {
                        //another process may have signed out, or replaced, the saved session already
                        var data = await session.File.ReadAsync(cancellationToken).ConfigureAwait(false);
                        if (data is null || data.SessionId != session.SessionId)
                            return null;

                        session.File.Delete();
                        return data.RefreshToken;
                    },
                    cancellationToken).ConfigureAwait(false);
            }
            else
            {
                var tokenResult = await userTokenStore.GetTokenAsync(user, ct: cancellationToken).ConfigureAwait(false);
                refreshToken = tokenResult.Succeeded ? tokenResult.Token.RefreshToken?.RefreshToken.ToString() : null;
            }

            await userTokenStore.ClearTokenAsync(user, ct: cancellationToken).ConfigureAwait(false);
            userTokenStore.AttachedSession = null;
            CurrentUser = null;
            CurrentAuthenticationSchemeName = null;

            if (refreshToken is null)
                return false;

            // Revoke the refresh token with the client of the flow that obtained it: the SSO server ignores a
            // revocation asked by any other client.
#pragma warning disable CA1031 // Do not catch general exception types
            try
            {
                var configuration = await openIdConnectConfigurationService.GetOpenIdConnectConfigurationAsync(
                    Scheme.Parse(authenticationSchemeName),
                    cancellationToken).ConfigureAwait(false);
                if (configuration is not { RevocationEndpoint: not null, HttpClient: not null })
                {
                    logger.RefreshTokenRevocationFailed("the SSO server exposes no revocation endpoint", null);
                    return false;
                }

                using var request = new TokenRevocationRequest
                {
                    Address = configuration.RevocationEndpoint.AbsoluteUri,
                    ClientCredentialStyle = ClientCredentialStyle.PostBody,
                    ClientId = configuration.ClientId.ToString(),
                    ClientSecret = configuration.ClientSecret?.ToString(),
                    Token = refreshToken,
                    TokenTypeHint = OidcConstants.TokenTypes.RefreshToken
                };
                var response = await configuration.HttpClient.RevokeTokenAsync(request, cancellationToken).ConfigureAwait(false);
                if (response.IsError)
                {
                    logger.RefreshTokenRevocationFailed(response.Error, response.Exception);
                    return false;
                }

                return true;
            }
            catch (Exception e) when (e is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                logger.RefreshTokenRevocationFailed(e.Message, e);
                return false;
            }
#pragma warning restore CA1031 // Do not catch general exception types
        }

        public async Task<bool> TryRestoreSessionAsync(CancellationToken cancellationToken = default)
        {
            if (sessionFile is null)
                return false;

            var data = await sessionFile.ReadAsync(cancellationToken).ConfigureAwait(false);
            if (data is null)
                return false;

            //a session is restored only for the authority and the client that issued it
            var openIdConnectOptions = openIdConnectOptionsMonitor.Get(data.AuthenticationScheme);
            if (openIdConnectOptions.ClientId != data.ClientId ||
                openIdConnectOptions.Authority?.TrimEnd('/') != data.Authority.TrimEnd('/'))
                return false;

            userTokenStore.AttachedSession = new AttachedSession(sessionFile, data.SessionId);
            CurrentUser = data.ToPrincipal();
            CurrentAuthenticationSchemeName = data.AuthenticationScheme;
            return true;
        }

        // Helpers.
        private void StartSession(ClaimsPrincipal user, string authenticationSchemeName)
        {
            //a new sign in stays in memory until it's saved, leaving any saved session as it is
            userTokenStore.AttachedSession = null;
            CurrentUser = user;
            CurrentAuthenticationSchemeName = authenticationSchemeName;
        }
    }
}
