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

using Etherna.Authentication.Native.CodeFlow;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Etherna.Authentication.Native
{
    // An SSO server on loopback, for the api key flow: discovery, password and refresh grants issuing one-time
    // refresh tokens like the Etherna SSO, refresh token revocation, and an api echoing the authorization header.
    internal sealed class FakeSsoServer : IAsyncDisposable
    {
        // Consts.
        public const string UserId = "userId";

        // Fields.
        private readonly WebApplication app;
        private readonly ConcurrentDictionary<string, string> liveRefreshTokens = new(); //refresh token -> client id
        private int issuedTokens;
        private int refreshes;

        // Constructor.
        private FakeSsoServer(WebApplication app)
        {
            this.app = app;
        }

        // Properties.
        public int AccessTokenLifetimeSeconds { get; set; } = 3600;
        public string Authority => app.Urls.Single() + "/";
        public TimeSpan RefreshDelay { get; set; }
        public int Refreshes => refreshes;
        public bool RefusesRefreshes { get; set; }
        public bool RevocationFails { get; set; }
        public ConcurrentQueue<(string ClientId, string Token)> Revocations { get; } = new();

        // Methods.
        public async ValueTask DisposeAsync()
        {
            await app.StopAsync();
            await app.DisposeAsync();
        }

        public bool IsRefreshTokenLive(string refreshToken) => liveRefreshTokens.ContainsKey(refreshToken);

        // Static methods.
        public static async Task<FakeSsoServer> StartAsync()
        {
            var builder = WebApplication.CreateSlimBuilder();
            builder.Logging.ClearProviders();
            builder.Services.AddSingleton<IHostLifetime>(new NullHostLifetime());
            builder.WebHost.ConfigureKestrel(options => options.Listen(IPAddress.Loopback, 0));
            var server = new FakeSsoServer(builder.Build());
            server.MapEndpoints();
            await server.app.StartAsync();
            return server;
        }

        // Helpers.
        private static string Base64UrlEncode(string value) =>
            Convert.ToBase64String(Encoding.UTF8.GetBytes(value)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        //a client authenticates in the body, or with basic authentication of its form-urlencoded id
        private static string GetClientId(HttpRequest request, IFormCollection form)
        {
            var authorization = request.Headers.Authorization.ToString();
            if (!authorization.StartsWith("Basic ", StringComparison.Ordinal))
                return form["client_id"].ToString();

            var credentials = Encoding.UTF8.GetString(Convert.FromBase64String(authorization["Basic ".Length..]));
            return WebUtility.UrlDecode(credentials.Split(':')[0]);
        }

        private IResult IssueTokens(string clientId)
        {
            //an unsigned jwt, read by the api key flow for the claims of the user
            var tokenNumber = Interlocked.Increment(ref issuedTokens);
            var accessToken = Base64UrlEncode("""{"alg":"none","typ":"JWT"}""") + "." +
                Base64UrlEncode($$"""{"sub":"{{UserId}}","name":"user","token_number":"{{tokenNumber}}"}""") + ".";
            var refreshToken = $"refreshToken{tokenNumber}";
            liveRefreshTokens[refreshToken] = clientId;

            return Results.Text(
                $$"""
                {
                  "access_token": "{{accessToken}}",
                  "token_type": "Bearer",
                  "expires_in": {{AccessTokenLifetimeSeconds}},
                  "refresh_token": "{{refreshToken}}",
                  "scope": "openid offline_access"
                }
                """,
                "application/json");
        }

        private void MapEndpoints()
        {
            app.MapGet("/.well-known/openid-configuration", (HttpRequest request) =>
            {
                var authority = $"{request.Scheme}://{request.Host}";
                return Results.Text(
                    $$"""
                    {
                      "issuer": "{{authority}}",
                      "authorization_endpoint": "{{authority}}/connect/authorize",
                      "token_endpoint": "{{authority}}/connect/token",
                      "revocation_endpoint": "{{authority}}/connect/revocation",
                      "userinfo_endpoint": "{{authority}}/connect/userinfo",
                      "jwks_uri": "{{authority}}/.well-known/jwks"
                    }
                    """,
                    "application/json");
            });
            app.MapGet("/.well-known/jwks", () => Results.Text("""{ "keys": [] }""", "application/json"));
            app.MapGet("/api/echo", (HttpRequest request) => Results.Text(request.Headers.Authorization.ToString()));
            app.MapPost("/connect/revocation", async (HttpRequest request) =>
            {
                var form = await request.ReadFormAsync();
                Revocations.Enqueue((GetClientId(request, form), form["token"].ToString()));
                if (RevocationFails)
                    return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);

                liveRefreshTokens.TryRemove(form["token"].ToString(), out _);
                return Results.Ok();
            });
            app.MapPost("/connect/token", async (HttpRequest request) =>
            {
                var form = await request.ReadFormAsync();
                var clientId = GetClientId(request, form);
                if (form["grant_type"] == "password")
                    return IssueTokens(clientId);

                // Refresh tokens are one-time: the first refresh consumes the token.
                Interlocked.Increment(ref refreshes);
                await Task.Delay(RefreshDelay);
                if (RefusesRefreshes ||
                    !liveRefreshTokens.TryRemove(form["refresh_token"].ToString(), out var tokenClientId) ||
                    tokenClientId != clientId)
                    return Results.Json(new { error = "invalid_grant" }, statusCode: StatusCodes.Status400BadRequest);
                return IssueTokens(clientId);
            });
        }
    }
}
