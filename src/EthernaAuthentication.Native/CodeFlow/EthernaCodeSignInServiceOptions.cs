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

using System;

namespace Etherna.Authentication.Native.CodeFlow
{
    public class EthernaCodeSignInServiceOptions
    {
        public string AuthenticationSchemeName { get; set; } = EthernaNativeDefaults.CodeAuthenticationScheme;
        public int ReturnUrlPort { get; set; }

        /// <summary>
        /// How long a sign in waits for the user to complete it in the browser, 5 minutes by default.
        /// <see cref="System.Threading.Timeout.InfiniteTimeSpan"/> waits until the sign in is cancelled.
        /// </summary>
        public TimeSpan SignInTimeout { get; set; } = SystemBrowser.DefaultSignInTimeout;

        /// <summary>
        /// Receives the sign in url right before the system browser is opened, so the application can show it
        /// to the user, to open it by hand when no browser window appears. The SSO server redirects to a
        /// loopback listener on this machine, so the url completes the sign in only from a browser that
        /// reaches it, as one running on this same machine.
        /// </summary>
        public Action<string>? SignInUrlCallback { get; set; }
    }
}
