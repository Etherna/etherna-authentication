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

namespace Etherna.Authentication.Native
{
    /// <summary>
    /// Options of <see cref="IEthernaSignInService"/>.
    /// </summary>
    public class EthernaSignInServiceOptions
    {
        /// <summary>
        /// The file keeping a session across runs of the application, once saved with
        /// <see cref="IEthernaSignInService.SaveSessionAsync"/>. Created readable by its owner only, it holds the
        /// tokens of the session. Null, the default, keeps every session in memory only.
        /// </summary>
        /// <remarks>
        /// A lock file is kept beside it, named after it with the <c>.lock</c> extension appended: the processes
        /// sharing the session take it to refresh the tokens one at a time.
        /// </remarks>
        public string? SessionFilePath { get; set; }
    }
}
