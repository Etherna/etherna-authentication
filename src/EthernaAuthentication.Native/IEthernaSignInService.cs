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
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;

namespace Etherna.Authentication.Native
{
    /// <summary>
    /// Sign in a user with any of the registered native authentication flows.
    /// The flow is selected at sign-in time, choosing the <c>SignInAsync</c> overload.
    /// </summary>
    public interface IEthernaSignInService
    {
        // Properties.
        /// <summary>
        /// The authentication scheme name of the flow used by the current sign-in,
        /// or <c>null</c> if no user is signed in.
        /// </summary>
        string? CurrentAuthenticationSchemeName { get; }

        /// <summary>
        /// The currently signed-in user, or <c>null</c> if no user is signed in.
        /// </summary>
        ClaimsPrincipal? CurrentUser { get; }

        /// <summary>
        /// Whether a user is currently signed in.
        /// </summary>
        bool IsAuthenticated { get; }

        // Methods.
        /// <summary>
        /// Save the current session in the file of <see cref="EthernaSignInServiceOptions.SessionFilePath"/>,
        /// replacing any session saved before, and keep it saved at every token refresh. A session already saved,
        /// or restored, is left as it is.
        /// </summary>
        /// <param name="cancellationToken">The cancellation token</param>
        /// <exception cref="InvalidOperationException">No session file is configured, or no user is signed in</exception>
        Task SaveSessionAsync(CancellationToken cancellationToken = default);

        /// <summary>
        /// Sign in interactively with the code flow, opening the system browser. The session stays in memory,
        /// until <see cref="SaveSessionAsync"/>.
        /// </summary>
        /// <param name="cancellationToken">Stops waiting for the sign in to complete in the browser</param>
        Task SignInAsync(CancellationToken cancellationToken = default);

        /// <summary>
        /// Sign in with an Etherna api key (password flow), without user interaction. The session stays in
        /// memory, until <see cref="SaveSessionAsync"/>.
        /// </summary>
        /// <param name="apiKey">The Etherna api key</param>
        /// <param name="cancellationToken">The cancellation token</param>
        Task SignInAsync(string apiKey, CancellationToken cancellationToken = default);

        /// <summary>
        /// Sign out the current user: delete the saved session if it is the current one, clear the current user,
        /// and revoke the refresh token on the SSO server. The user is signed out on this machine even when the
        /// revocation fails.
        /// </summary>
        /// <param name="cancellationToken">The cancellation token</param>
        /// <returns>True if the SSO server revoked the refresh token, false if it couldn't, or there was nothing
        /// to revoke</returns>
        Task<bool> SignOutAsync(CancellationToken cancellationToken = default);

        /// <summary>
        /// Restore the session saved in the file of <see cref="EthernaSignInServiceOptions.SessionFilePath"/>,
        /// without user interaction. Then the current user and its tokens are those of the saved session, kept
        /// saved at every token refresh. A session saved for another authority, or another client, is not restored.
        /// </summary>
        /// <param name="cancellationToken">The cancellation token</param>
        /// <returns>False if there is no session to restore</returns>
        Task<bool> TryRestoreSessionAsync(CancellationToken cancellationToken = default);
    }
}
