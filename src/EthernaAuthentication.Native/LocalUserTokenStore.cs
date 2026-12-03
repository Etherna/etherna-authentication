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
using Etherna.Authentication.Native.Session;
using System;
using System.Collections.Concurrent;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;

namespace Etherna.Authentication.Native
{
    public sealed class LocalUserTokenStore : IUserTokenStore
    {
        // Consts.
        internal const string SessionEndedError = "session_ended";

        // Fields.
        private readonly ConcurrentDictionary<string, TokenForParameters> tokenDictionary = new();

        // Properties.
        // The tokens of a session kept in the session file are read from the file at every request, to see the
        // refreshes of the other processes sharing it, and written there at every refresh.
        internal AttachedSession? AttachedSession { get; set; }

        // Methods.
        public Task ClearTokenAsync(
            ClaimsPrincipal user,
            UserTokenRequestParameters? parameters = null,
            CancellationToken ct = new())
        {
            ArgumentNullException.ThrowIfNull(user);

            var sub = user.FindFirst("sub")?.Value ?? throw new InvalidOperationException("no sub claim");

            tokenDictionary.TryRemove(sub, out _);
            return Task.CompletedTask;
        }

        public async Task<TokenResult<TokenForParameters>> GetTokenAsync(
            ClaimsPrincipal user,
            UserTokenRequestParameters? parameters = null,
            CancellationToken ct = new())
        {
            ArgumentNullException.ThrowIfNull(user);

            if (AttachedSession is { } session)
            {
                var data = await session.File.ReadAsync(ct).ConfigureAwait(false);
                return data is not null && data.SessionId == session.SessionId
                    ? TokenResult.Success(data.ToTokenForParameters())
                    : TokenResult.Failure(
                        SessionEndedError,
                        "The saved session was signed out, or replaced, by another process.");
            }

            var sub = user.FindFirst("sub")?.Value ?? throw new InvalidOperationException("no sub claim");

            if (tokenDictionary.TryGetValue(sub, out var value))
                return TokenResult.Success(value);

            return TokenResult.Failure("not found");
        }

        public async Task StoreTokenAsync(
            ClaimsPrincipal user,
            UserToken token,
            UserTokenRequestParameters? parameters = null,
            CancellationToken ct = new())
        {
            ArgumentNullException.ThrowIfNull(token);
            ArgumentNullException.ThrowIfNull(user);

            // A refresh of the saved session runs holding its lock, and replaces the tokens in the file. Any other
            // store, as the one closing a sign in, stays in memory.
            if (AttachedSession is { File.IsLockHeld: true } session)
            {
                var data = await session.File.ReadAsync(ct).ConfigureAwait(false);
                if (data is not null && data.SessionId == session.SessionId)
                    await session.File.WriteAsync(data.WithToken(token), ct).ConfigureAwait(false);
                return;
            }

            var sub = user.FindFirst("sub")?.Value ?? throw new InvalidOperationException("no sub claim");
            tokenDictionary[sub] = new TokenForParameters(
                token,
                token.RefreshToken == null
                    ? null
                    : new UserRefreshToken(token.RefreshToken.Value, token.DPoPJsonWebKey)
            );
        }
    }
}
