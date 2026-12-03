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

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace Etherna.Authentication
{
    /// <summary>
    /// Reads the identity of the current user: from the claims of its principal, and from the userinfo endpoint
    /// of the SSO server for a claim the principal lacks. Cancelling the token of a method ends the request to
    /// the endpoint with an <see cref="System.OperationCanceledException"/>.
    /// </summary>
    public interface IEthernaOpenIdConnectClient
    {
        Task<string> GetClientIdAsync(CancellationToken cancellationToken = default);
        Task<string> GetEtherAddressAsync(CancellationToken cancellationToken = default);
        Task<string[]> GetEtherPrevAddressesAsync(CancellationToken cancellationToken = default);
        Task<string[]> GetRolesAsync(CancellationToken cancellationToken = default);
        Task<string> GetUserIdAsync(CancellationToken cancellationToken = default);
        Task<string> GetUsernameAsync(CancellationToken cancellationToken = default);
        Task<bool> HasScopesAsync(params string[] scopes);

        /// <summary>
        /// Whether the user has all the scopes. The overload taking a cancellation token, which can't follow the
        /// params array of the other one.
        /// </summary>
        /// <param name="scopes">The scopes to look for</param>
        /// <param name="cancellationToken">The cancellation token</param>
        Task<bool> HasScopesAsync(IEnumerable<string> scopes, CancellationToken cancellationToken);

        /// <summary>
        /// Asks the userinfo endpoint whether it still accepts the user access token
        /// </summary>
        /// <returns>
        /// True if the endpoint answered 401: the token isn't valid anymore, e.g. because its user was
        /// deleted after the issuance. False in any other case, also when the endpoint can't be asked
        /// (principal without a subject, no access token) or fails in a different way
        /// </returns>
        Task<bool> IsUserTokenRejectedAsync(CancellationToken cancellationToken = default);

        Task<string?> TryGetClientIdAsync(CancellationToken cancellationToken = default);
        Task<string?> TryGetEtherAddressAsync(CancellationToken cancellationToken = default);
        Task<string[]?> TryGetEtherPrevAddressesAsync(CancellationToken cancellationToken = default);
        Task<string[]?> TryGetRolesAsync(CancellationToken cancellationToken = default);
        Task<string?> TryGetUserIdAsync(CancellationToken cancellationToken = default);
        Task<string?> TryGetUsernameAsync(CancellationToken cancellationToken = default);
    }
}