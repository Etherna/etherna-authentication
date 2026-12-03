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

using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;

namespace Etherna.Authentication.Native.CodeFlow
{
    public interface IEthernaCodeSignInService
    {
        // Properties.
        string AuthenticationSchemeName { get; }

        // Methods.
        /// <summary>
        /// Sign in interactively with the code flow, opening the system browser.
        /// </summary>
        /// <param name="cancellationToken">Stops waiting for the sign in to complete in the browser</param>
        /// <returns>The signed-in user</returns>
        Task<ClaimsPrincipal> SignInAsync(CancellationToken cancellationToken = default);
    }
}
