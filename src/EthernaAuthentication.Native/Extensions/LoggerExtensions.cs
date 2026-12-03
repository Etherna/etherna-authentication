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

using Microsoft.Extensions.Logging;
using System;

namespace Etherna.Authentication.Native.Extensions
{
    /*
     * Always group similar log delegates by type, always use incremental event ids.
     * Last event id is: 0
     */
    internal static class LoggerExtensions
    {
        // Fields.
        //*** WARNING LOGS ***
        private static readonly Action<ILogger, string?, Exception> _refreshTokenRevocationFailed =
            LoggerMessage.Define<string?>(
                LogLevel.Warning,
                new EventId(0, nameof(RefreshTokenRevocationFailed)),
                "The refresh token of the session signed out was not revoked on the SSO server: {Error}. The session is signed out on this machine only, until the refresh token expires");

        // Methods.
        public static void RefreshTokenRevocationFailed(this ILogger logger, string? error, Exception? exception) =>
            _refreshTokenRevocationFailed(logger, error, exception!);
    }
}
