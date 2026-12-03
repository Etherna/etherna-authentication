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

using Duende.IdentityModel.OidcClient.Browser;
using Etherna.Authentication.Native.CodeFlow;
using System;
using System.Threading;
using System.Threading.Tasks;

namespace Etherna.Authentication.Native
{
    // The test SDK builds the test project as an executable, whose entry point the test runner doesn't use.
    // The tests start it as a child process when they need a whole process of their own, like to signal it.
    internal static class Program
    {
        // Consts.
        public const string ReadyLine = "ready";
        public const string WaitSignInCommand = "wait-sign-in";

        // Static methods.
        public static async Task Main(string[] args)
        {
            if (args is not [WaitSignInCommand])
                return;

            //a browser sign in that waits for its callback until the timeout, printing when it starts waiting
            var browser = new SystemBrowser(
                signInTimeout: TimeSpan.FromSeconds(30),
                signInUrlCallback: _ => Console.WriteLine(ReadyLine),
                openBrowser: _ => null);
            await browser.InvokeAsync(
                new BrowserOptions("https://sso.etherna.io/connect/authorize", $"http://127.0.0.1:{browser.Port}"),
                CancellationToken.None);
        }
    }
}
