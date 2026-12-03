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
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace Etherna.Authentication.Native.Session
{
    // Replaces the concurrency control of Duende token management, which runs one refresh at a time per refresh
    // token within a process only. The SSO issues one-time refresh tokens: when processes share a saved session,
    // the first refresh consumes the token the others hold, so they refresh one at a time under the lock of the
    // session file, each taking the tokens of a refresh already done by another one.
    internal sealed class SessionRefreshConcurrencyControl(
        LocalUserTokenStore userTokenStore)
        : IUserTokenRequestConcurrencyControl
    {
        // Fields.
        private readonly ConcurrentDictionary<string, Lazy<Task<TokenResult<UserToken>>>> runningRefreshes = new();

        // Methods.
        public Task<TokenResult<UserToken>> ExecuteWithConcurrencyControlAsync(
            UserRefreshToken key,
            Func<Task<TokenResult<UserToken>>> tokenRetriever,
            CancellationToken ct = default) =>
            ExecuteWithConcurrencyControlAsync(key, new UserTokenRequestParameters(), tokenRetriever, ct);

        public async Task<TokenResult<UserToken>> ExecuteWithConcurrencyControlAsync(
            UserRefreshToken key,
            UserTokenRequestParameters parameters,
            Func<Task<TokenResult<UserToken>>> tokenRetriever,
            CancellationToken ct = default)
        {
            ArgumentNullException.ThrowIfNull(key);
            ArgumentNullException.ThrowIfNull(parameters);

            //the callers of a refresh in flight with the same token and scheme wait for its result
            var requestKey = $"{parameters.ChallengeScheme}:{key.RefreshToken}";
            var refresh = runningRefreshes.GetOrAdd(
                requestKey,
                _ => new Lazy<Task<TokenResult<UserToken>>>(() => RefreshAsync(key, tokenRetriever, ct)));
            try
            {
                return await refresh.Value.ConfigureAwait(false);
            }
            finally
            {
                runningRefreshes.TryRemove(new KeyValuePair<string, Lazy<Task<TokenResult<UserToken>>>>(requestKey, refresh));
            }
        }

        // Helpers.
        private async Task<TokenResult<UserToken>> RefreshAsync(
            UserRefreshToken key,
            Func<Task<TokenResult<UserToken>>> tokenRetriever,
            CancellationToken cancellationToken)
        {
            var session = userTokenStore.AttachedSession;
            if (session is null)
                return await tokenRetriever().ConfigureAwait(false);

            return await session.File.RunLockedAsync(
                async () =>
                {
                    var data = await session.File.ReadAsync(cancellationToken).ConfigureAwait(false);
                    if (data is null || data.SessionId != session.SessionId)
                        return TokenResult.Failure(
                            LocalUserTokenStore.SessionEndedError,
                            "The saved session was signed out, or replaced, by another process.");

                    //another process refreshed the session since its tokens were read here
                    if (data.RefreshToken != key.RefreshToken.ToString())
                        return TokenResult.Success(data.ToUserToken());

                    // The refresh writes the new tokens to the file through the store, still under the lock.
                    // A refused refresh token is not going to be accepted anymore: the saved session is over.
                    var result = await tokenRetriever().ConfigureAwait(false);
                    if (!result.Succeeded && result.FailedResult.Error == OidcConstants.TokenErrors.InvalidGrant)
                        session.File.Delete();
                    return result;
                },
                cancellationToken).ConfigureAwait(false);
        }
    }
}
