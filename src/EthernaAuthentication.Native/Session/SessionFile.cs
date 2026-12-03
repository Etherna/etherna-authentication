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
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Etherna.Authentication.Native.Session
{
    // The session file, shared by the processes of the application. It is written only under its lock, which
    // the processes take one at a time, and always replaced at once, so it can be read without the lock.
    internal sealed class SessionFile(string filePath)
    {
        // Fields.
        private readonly AsyncLocal<bool> isLockHeld = new();
        private static readonly TimeSpan LockRetryDelay = TimeSpan.FromMilliseconds(50);
        //longer than a refresh holding the lock: the first one of a process sends up to three requests
        //(discovery, signing keys, token), each with the 60 seconds of the default backchannel timeout
        private static readonly TimeSpan LockTimeout = TimeSpan.FromMinutes(5);

        // Properties.
        public string FilePath { get; } = filePath;

        //whether the code running is inside RunLockedAsync, holding the lock
        public bool IsLockHeld => isLockHeld.Value;

        public string LockFilePath => FilePath + ".lock";

        // Methods.
        public void Delete() => File.Delete(FilePath);

        // Null when there is no session: no file, a file not readable as a session, or of another version.
        public async Task<SessionFileData?> ReadAsync(CancellationToken cancellationToken)
        {
            SessionFileData? data;
            try
            {
                var json = await File.ReadAllBytesAsync(FilePath, cancellationToken).ConfigureAwait(false);
                data = JsonSerializer.Deserialize(json, SessionJsonSerializerContext.Default.SessionFileData);
            }
            catch (Exception e) when (e is DirectoryNotFoundException or FileNotFoundException or JsonException)
            {
                return null;
            }

            return data is { Version: SessionFileData.CurrentVersion } ? data : null;
        }

        public Task RunLockedAsync(Func<Task> action, CancellationToken cancellationToken) =>
            RunLockedAsync(
                async () =>
                {
                    await action().ConfigureAwait(false);
                    return true;
                },
                cancellationToken);

        // Waits for any other holder of the lock to release it, in this process or in another one.
        public async Task<T> RunLockedAsync<T>(Func<Task<T>> action, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(action);

            CreateDirectory();

            // The file lock excludes both other processes and other handles of this one.
            var waitTime = Stopwatch.StartNew();
            FileStream? lockStream = null;
            while (lockStream is null)
            {
                try
                {
                    lockStream = new FileStream(LockFilePath, BuildOwnerOnlyFileOptions(FileMode.OpenOrCreate, FileAccess.ReadWrite));
                }
                catch (IOException e)
                {
                    if (waitTime.Elapsed >= LockTimeout)
                        throw new TimeoutException($"The session lock {LockFilePath} is held by another process.", e);
                    await Task.Delay(LockRetryDelay, cancellationToken).ConfigureAwait(false);
                }
            }

            using (lockStream)
            {
                isLockHeld.Value = true;
                return await action().ConfigureAwait(false);
            }
        }

        //to call holding the lock
        public async Task WriteAsync(SessionFileData data, CancellationToken cancellationToken)
        {
            CreateDirectory();

            var tempFilePath = $"{FilePath}.{Guid.NewGuid():N}.tmp";
            try
            {
                var stream = new FileStream(tempFilePath, BuildOwnerOnlyFileOptions(FileMode.CreateNew, FileAccess.Write));
                await using (stream.ConfigureAwait(false))
                {
                    await JsonSerializer.SerializeAsync(
                        stream,
                        data,
                        SessionJsonSerializerContext.Default.SessionFileData,
                        cancellationToken).ConfigureAwait(false);

                    // On disk before the rename: the SSO server already consumed the previous refresh token, so
                    // a file lost to a crash would end the session. No asynchronous flush reaches the disk.
#pragma warning disable CA1849 // Call async methods when in an async method
                    stream.Flush(flushToDisk: true);
#pragma warning restore CA1849 // Call async methods when in an async method
                }

                //a rename replaces the file at once: a reader finds either the previous session or the new one
                File.Move(tempFilePath, FilePath, overwrite: true);
            }
            catch
            {
                File.Delete(tempFilePath);
                throw;
            }
        }

        // Helpers.
        private static FileStreamOptions BuildOwnerOnlyFileOptions(FileMode mode, FileAccess access)
        {
            var options = new FileStreamOptions { Access = access, Mode = mode, Share = FileShare.None };
            if (!OperatingSystem.IsWindows())
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            return options;
        }

        private void CreateDirectory()
        {
            var directoryPath = Path.GetDirectoryName(Path.GetFullPath(FilePath));
            if (directoryPath is null)
                return;

            if (OperatingSystem.IsWindows())
                Directory.CreateDirectory(directoryPath);
            else
                Directory.CreateDirectory(
                    directoryPath,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }
}
