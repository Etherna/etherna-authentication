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
using Duende.IdentityModel;
using System;

namespace Etherna.Authentication.Native
{
    /// <summary>
    /// The session of the signed in user is over, and a new sign in is required: its refresh token expired or
    /// was revoked, or another process sharing the session file signed it out or replaced it.
    /// </summary>
    public class EthernaSessionEndedException : InvalidOperationException
    {
        // Constructors.
        public EthernaSessionEndedException()
        { }

        public EthernaSessionEndedException(string message)
            : base(message)
        { }

        public EthernaSessionEndedException(string message, Exception innerException)
            : base(message, innerException)
        { }

        // Static methods.
        internal static void ThrowIfSessionEnded(FailedResult failure)
        {
            if (failure.Error is OidcConstants.TokenErrors.InvalidGrant or LocalUserTokenStore.SessionEndedError)
                throw new EthernaSessionEndedException(
                    $"The session is over, sign in again: {failure.ErrorDescription ?? failure.Error}");
        }
    }
}
