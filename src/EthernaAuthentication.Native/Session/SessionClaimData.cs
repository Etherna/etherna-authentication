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

namespace Etherna.Authentication.Native.Session
{
    internal sealed class SessionClaimData
    {
        // Properties.
        public required string Issuer { get; init; }
        public required string OriginalIssuer { get; init; }
        public required string Type { get; init; }
        public required string Value { get; init; }
        public required string ValueType { get; init; }
    }
}
