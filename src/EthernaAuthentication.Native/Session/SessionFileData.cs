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

using Duende.AccessTokenManagement.OpenIdConnect;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using Atm = Duende.AccessTokenManagement;

namespace Etherna.Authentication.Native.Session
{
    // The content of the session file. Tokens are plain strings: the JSON converters of the Duende token types
    // are internal to their assembly, and can't serve a source generated context.
    internal sealed record SessionFileData
    {
        // Consts.
        public const int CurrentVersion = 1;

        // Properties.
        public required string AccessToken { get; init; }
        public string? AccessTokenType { get; init; }
        public required string AuthenticationScheme { get; init; }
        public string? AuthenticationType { get; init; }
        public required string Authority { get; init; }
        public required IReadOnlyList<SessionClaimData> Claims { get; init; }
        public required string ClientId { get; init; }
        public required DateTimeOffset Expiration { get; init; }
        public string? IdentityToken { get; init; }
        public string? NameClaimType { get; init; }
        public string? RefreshToken { get; init; }
        public string? RoleClaimType { get; init; }
        public string? Scope { get; init; }
        public required string SessionId { get; init; } //from the sign in, through all the token refreshes
        public required int Version { get; init; }

        // Methods.
        public ClaimsPrincipal ToPrincipal() =>
            new(new ClaimsIdentity(
                Claims.Select(c => new Claim(c.Type, c.Value, c.ValueType, c.Issuer, c.OriginalIssuer)),
                AuthenticationType,
                NameClaimType,
                RoleClaimType));

        public TokenForParameters ToTokenForParameters()
        {
            var token = ToUserToken();
            return new TokenForParameters(
                token,
                token.RefreshToken is null ? null : new UserRefreshToken(token.RefreshToken.Value, null));
        }

        public UserToken ToUserToken() =>
            new()
            {
                AccessToken = Atm.AccessToken.Parse(AccessToken),
                AccessTokenType = Atm.AccessTokenType.ParseOrDefault(AccessTokenType),
                ClientId = Atm.ClientId.Parse(ClientId),
                Expiration = Expiration,
                IdentityToken = Atm.IdentityToken.ParseOrDefault(IdentityToken),
                RefreshToken = RefreshToken is null ? null : Atm.RefreshToken.Parse(RefreshToken),
                Scope = Atm.Scope.ParseOrDefault(Scope)
            };

        public SessionFileData WithToken(UserToken token)
        {
            ArgumentNullException.ThrowIfNull(token);

            //a refresh response can leave out the identity token and the scope, which don't change
            return this with
            {
                AccessToken = token.AccessToken.ToString(),
                AccessTokenType = token.AccessTokenType?.ToString(),
                Expiration = token.Expiration,
                IdentityToken = token.IdentityToken?.ToString() ?? IdentityToken,
                RefreshToken = token.RefreshToken?.ToString(),
                Scope = token.Scope?.ToString() ?? Scope
            };
        }

        // Static methods.
        public static SessionFileData FromSession(
            string sessionId,
            string authority,
            string authenticationScheme,
            ClaimsPrincipal user,
            UserToken token)
        {
            ArgumentNullException.ThrowIfNull(token);
            ArgumentNullException.ThrowIfNull(user);

            var identity = user.Identity as ClaimsIdentity;
            return new SessionFileData
            {
                AccessToken = token.AccessToken.ToString(),
                AccessTokenType = token.AccessTokenType?.ToString(),
                AuthenticationScheme = authenticationScheme,
                AuthenticationType = identity?.AuthenticationType,
                Authority = authority,
                Claims = user.Claims
                    .Select(c => new SessionClaimData
                    {
                        Issuer = c.Issuer,
                        OriginalIssuer = c.OriginalIssuer,
                        Type = c.Type,
                        Value = c.Value,
                        ValueType = c.ValueType
                    })
                    .ToArray(),
                ClientId = token.ClientId.ToString(),
                Expiration = token.Expiration,
                IdentityToken = token.IdentityToken?.ToString(),
                NameClaimType = identity?.NameClaimType,
                RefreshToken = token.RefreshToken?.ToString(),
                RoleClaimType = identity?.RoleClaimType,
                Scope = token.Scope?.ToString(),
                SessionId = sessionId,
                Version = CurrentVersion
            };
        }
    }
}
