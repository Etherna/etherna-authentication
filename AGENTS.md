# Etherna Authentication

Etherna Authentication is a set of **.NET client libraries** (NuGet packages) to authenticate users and applications against the Etherna SSO server — it is a library solution, not a runnable application. Four packages: `Etherna.Authentication` (common constants, abstractions, and the OpenID Connect client base), `Etherna.Authentication.AspNetCore` (code-flow authentication for ASP.NET Core applications), `Etherna.Authentication.ClientCredentials` (client credentials flow for applications and services, without user interaction), and `Etherna.Authentication.Native` (sign-in services and user token management for native .NET applications, with code and api-key/password flows).

## Build, run, test

Projects multi-target **net9.0 and net10.0**. The root `Directory.Build.props` holds only the path of the GitVersion version file (below): every `.csproj` carries its own full property block — `TreatWarningsAsErrors=true`, `AnalysisMode=AllEnabledByDefault`, `Nullable=enable`, `EnableNETAnalyzers=true`, `IsAotCompatible=true` — warnings break the build. When adding a project, copy the property block from an existing one.

```bash
dotnet restore EthernaAuthentication.sln
dotnet build EthernaAuthentication.sln -c Release    # compiles both target frameworks
dotnet test EthernaAuthentication.sln -c Release     # runs the test/ projects (xUnit)
```

Every test project targets exactly one source project, named after it: `test/<SourceProject>.UnitTest` tests `src/<SourceProject>` and references only it. Never test a project from another project's test suite — when covering a source project that has no test project yet, create its own. `EthernaAuthentication.Native.UnitTest` has an entry point of its own (`Program`, with `GenerateProgramFile` off), which the tests start as a child process when they need a whole process, like to send it a signal.

There is nothing to run: `dotnet build` (warnings-as-errors on every target framework) plus `dotnet test` are the verification steps. Because the libraries compile against the lowest target (`net9.0`), do not use APIs introduced only in net10.0 — it would pass on `net10.0` and fail the build on `net9.0`.

Versioning is automatic via **GitVersion** (`GitVersion.MsBuild` in every project, plus SourceLink). Every build instance of a project, the outer build and one per target framework, runs GitVersion and reads back the version file it writes, and the inner builds run in parallel: with the default path, one per project, a build can read the file while another is rewriting it, and fails on an empty file. `Directory.Build.props` gives every instance its own file, `obj/gitversion.<target framework>.json` (`obj/gitversion..json` for the outer build). The pack has two outer instances of a project referenced by another package, its own pack and the request of its version, which NuGet sends with `BuildProjectReferences=false`: the deploy workflows pass the same property to `dotnet pack --no-build`, so the two are one instance, and GitVersion runs once on that file. The override stays in props, imported before the ones of the package, which freeze the arguments of the tool with the value they find, and it can't use `$(BaseIntermediateOutputPath)`, still undefined there. CI (`.github/workflows/`): pushes to `dev` and `release/**` build, test and pack, the test and the pack reusing the build (`--no-build`), and push unstable packages to Etherna's own NuGet server, `https://nuget.etherna.io/v3/index.json`; tags `v*.*.*` build, test and pack the same way, and push stable packages to NuGet. The NuGet push carries no stored key: it authenticates with the trusted publishing of nuget.org, where the deploy job asks GitHub for an OIDC token (`permissions: id-token: write`) and `NuGet/login` exchanges it, right before the push, for an API key that lives one hour. nuget.org issues it by matching the token against a policy of the `etherna` organization owning the packages, registered on the repository owner, the repository and the workflow **file name** — renaming `nuget-stable-deploy.yml`, or moving the push into another workflow, stops the publish until the policy is updated on nuget.org — with the `NUGET_USER` organization secret naming the account that created it. nuget.etherna.io has no equivalent: the unstable deploy (`nuget-unstable-deploy.yml`) pushes there with the `NUGET_ETHERNA_APIKEY` organization secret.

## Architecture

Solution `EthernaAuthentication.sln`, four library projects. Project folders are named `EthernaAuthentication*`, root namespaces use `Etherna.Authentication[.<Module>]`; under the root, the namespace mirrors the folder path.

- **`src/EthernaAuthentication`** (`Etherna.Authentication`) — Core constants and abstractions shared by the other packages; offers no client registration by itself. Holds the Etherna constants (`EthernaDefaults`, `EthernaClaimTypes`, `EthernaScopes` — kept in sync with the SSO server), the OIDC client contract and base (`IEthernaOpenIdConnectClient`, `EthernaOpenIdConnectClientBase`, reading typed values from user claims via `Get…Async`/`TryGet…Async` pairs), `IDiscoveryDocumentService`/`DiscoveryDocumentService`, and `ClaimJsonSerializerContext` (source-generated JSON for AOT). A claim missing from a user principal is looked up on the userinfo endpoint, once per access token: the outcome is cached together with the token it was obtained with, and a different current token (a refresh, a new sign in) runs a new lookup, because the Native client is a singleton outliving tokens and users, while the scoped ASP.NET Core one sees one token per request. The cached outcome is a single immutable record, replaced in one step: keep it so, the singleton serves concurrent callers. The methods of the client take an optional `CancellationToken`, handed down to the access token, the discovery document and the userinfo request; a cancellation of the caller ends the lookup with an `OperationCanceledException` and caches nothing, unlike the timeout of the request. An error there (an error response, a failed request, or no answer within the 15 seconds of `UserInfoTimeout`) is logged as a warning and cached as no claims, so the `TryGet…Async` methods keep answering null instead of throwing; a failure telling nothing about the token (a failed request, no answer, a 5xx) is cached only for the minute of `UserInfoFailureRetryDelay`, then the endpoint is asked again. `IsUserTokenRejectedAsync` shares the same lookup and tells the hosts when the endpoint answered 401, the token not being valid anymore. `UserInfoFailureRetryDelay` and `UserInfoTimeout` are internal, overridden only by the unit tests (`InternalsVisibleTo`). Log messages are `LoggerMessage` delegates in `Extensions/LoggerExtensions`. Depends on `IdentityModel` and `Microsoft.Extensions.Logging.Abstractions` only.
- **`src/EthernaAuthentication.AspNetCore`** (`Etherna.Authentication.AspNetCore`) — Code-flow client for ASP.NET Core applications. Registration via the `AddEthernaOpenIdConnect` overloads on `AuthenticationBuilder`, which also register automatic user access token management (`Duende.AccessTokenManagement.OpenIdConnect`) bound to the registered scheme, unless the application already registered its own; token refresh requires the application to request the `offline_access` scope. Its `EthernaOpenIdConnectClient` reads claims from the current `HttpContext`, consumes the managed user access token (falling back to the raw session token for plain bearer-authenticated requests), and is registered **scoped** because of its user claims cache.
- **`src/EthernaAuthentication.ClientCredentials`** (`Etherna.Authentication.ClientCredentials`) — Client credentials (machine-to-machine) flow for applications and services, built on `Duende.AccessTokenManagement` (base package, no ASP.NET dependency — usable from console apps too). Registration via `AddEthernaClientCredentials` on `IServiceCollection`, which returns an `IEthernaClientCredentialsBuilder` to register named token clients, each optionally paired with a managed `HttpClient` attaching the access token as bearer. The token endpoint is built by convention (`{ssoBaseUrl}/connect/token`) without network discovery, so the SSO server is not required to be reachable at startup.
- **`src/EthernaAuthentication.Native`** (`Etherna.Authentication.Native`) — Client for native .NET applications, with user token management built on `Duende.AccessTokenManagement.OpenIdConnect` (`LocalUserTokenStore`, `LocalUserAccessTokenRetriever`). Registration via the single `AddEthernaOidcClient` on `IServiceCollection`, which wires **both** sign-in flows together: `CodeFlow/` (`EthernaCodeSignInService` + `SystemBrowser`/`LoopbackHttpListener` — opens the system browser and receives the SSO redirect on a local listener) and `PasswordFlow/` (`EthernaApiKeySignInService` — api-key authentication without user interaction, on the SSO client dedicated to api keys). The flow is selected only at sign-in time through the `IEthernaSignInService` facade (`EthernaSignInService`), choosing the `SignInAsync()` / `SignInAsync(apiKey)` overload — no registration-time commitment (EAUTH-21). Each flow runs on its own OpenID Connect scheme (constants in `EthernaNativeDefaults`) because the client ids differ, so sign-in and token refresh always pass the scheme of the flow in use explicitly; the code flow scheme is also the default challenge scheme, required by Duende token management when more than one scheme is registered. `SystemBrowser` watches the browser opener for the whole wait, not for a fixed time, since an opener can live as long as the browser it starts (`xdg-open` runs it in the foreground when it detects no desktop environment): an exit with an error code fails the sign-in at once, with the advice to sign in with an api key; the wait for the redirect ends at `SignInTimeout` of `EthernaCodeSignInServiceOptions` (5 minutes by default) or when the token passed to `SignInAsync` is cancelled. A wait ended with no callback frees the port of the listener at once, so a new sign-in can bind it again; a callback received keeps the listener a moment more, to deliver its page to the browser. `LoopbackHttpListener` runs Kestrel on a generic host whose `IHostLifetime` is `NullHostLifetime`: the console lifetime a host registers by default takes SIGINT, SIGQUIT and SIGTERM from the whole process of the application, which then couldn't be stopped while the sign-in waits. A session is kept across runs only when the application asks for it (EAUTH-44): with `EthernaSignInServiceOptions.SessionFilePath` set, `SaveSessionAsync` writes the current session to that file and `TryRestoreSessionAsync` reads it back, both attaching it to `LocalUserTokenStore`, which from then on reads the tokens from the file at every request (to see the refreshes of other processes) and writes the refreshes there; a new `SignInAsync` detaches it, staying in memory. The file (`Session/SessionFile`) is JSON through the source-generated `SessionJsonSerializerContext`, over a DTO of plain strings because the JSON converters of the Duende token types are internal to their assembly; it is created with mode 0600 and replaced by a rename, and written only holding its lock file (`<file>.lock`, `FileShare.None`, which excludes other processes and other handles of the same one). The store tells the write of a refresh, made under the lock, from the one closing a sign-in by `SessionFile.IsLockHeld`, an `AsyncLocal` set by `RunLockedAsync`. The SSO issues one-time refresh tokens, so processes sharing a session must refresh one at a time: `SessionRefreshConcurrencyControl` replaces the `IUserTokenRequestConcurrencyControl` of Duende (registered before `AddOpenIdConnectAccessTokenManagement`, which only adds its own when none is registered), takes the lock, takes the tokens of a refresh another process already saved, and deletes the file when the SSO refuses the refresh (`invalid_grant`). A session over — refresh refused, file signed out or replaced by another process (each saved session has its own `SessionId`) — surfaces as `EthernaSessionEndedException` from the managed `HttpClient`, thrown by `LocalUserAccessTokenRetriever`. `EthernaOpenIdConnectClient` doesn't throw it: the base reaches the token only through `TryGetUserAccessTokenAsync`, whose catch of `InvalidOperationException` takes it with the other token failures, so the client keeps answering from the claims of the principal, and a claim missing there reads as missing. `SignOutAsync` ends the session locally first, then revokes the refresh token itself through `IOpenIdConnectConfigurationService`, with the client id of the flow that obtained it (the SSO ignores the others), to tell the caller whether the revocation succeeded.

Key cross-cutting points:

- **This is a library: always `ConfigureAwait(false)`** on every await (`CA2007` is enforced by the analyzers). This is the opposite of the Etherna ASP.NET Core service repos (beehive, credit, gateway, index, sso), where `ConfigureAwait` is omitted.
- **Public API surface is the product.** These packages are published to NuGet and consumed by the other Etherna repos (e.g. `EthernaSdk` builds its user clients on `Etherna.Authentication.Native`): keep the public surface intentional, and remember both target frameworks must compile.
- **Native AOT / trim compatible** (`IsAotCompatible=true` everywhere): keep new code AOT-safe — JSON serialization goes through the source-generated `ClaimJsonSerializerContext`, no reflection-based serialization.
- Assemblies declare `[CLSCompliant(false)]` in `Properties/AssemblyInfo.cs`.
- **The license is GNU LGPL v3 or later**, stated by the `COPYING` + `COPYING.LESSER` text pair the GitHub detector reads as LGPL-3.0 (it recognises the lesser terms by that exact file name), and declared to the package registries by the `PackageLicenseExpression` of every packable `.csproj` — `LGPL-3.0-or-later`, the SPDX form of the source header wording, mutually exclusive with `PackageLicenseFile`, which no project sets (NuGet accepts a single license file anyway, and a file carries no machine readable identifier). Both texts are packed as package content.
- **Package icon**: every packable `.csproj` declares `PackageIcon` over the root `icon.png`, packed as content beside the license texts and the readme. It is the Etherna symbol (the eye/node, without lettering: these packages carry the company brand, having no product mark of their own), cyan `#00ABBF` on a transparent 256 px square canvas, centred, with its width spanning 224 px — legible on the light and on the dark themes of nuget.org and of the IDE package managers. The file is derived from the vector symbol of the brand kit (`logo-symbol.svg`, https://info.etherna.io/brand-kit/), which is not square: a change to the artwork regenerates it from there, rendering the vector and never scaling a raster, and never by editing the derived file.
- **Readme images**: `README.md` is packed as the readme of every package, and nuget.org renders only images hosted on its allowed domains (`img.shields.io`, `raw.githubusercontent.com`...): relative paths and other hosts are dropped, with a warning shown to the package owners. Every image in the readme is an absolute URL on an allowed host; the LGPL logo is the copy in `doc/lgplv3-with-text-154x68.png`, referenced through `raw.githubusercontent.com` on `main`.

## Issue tracker

Bugs and features are tracked in Jira project **EAUTH** (https://etherna.atlassian.net/projects/EAUTH). Branch names follow `feature/EAUTH-<id>-<slug>` / `improve/EAUTH-<id>-<slug>` / `fix/EAUTH-<id>-<slug>` — match this when creating branches. `dev` is the integration branch, `main` is stable; stable releases are tagged `v<version>`.

# Coding Style

## General Principles

- Keep commits clean: only include changes strictly necessary for the task at hand.
- A security fix keeps its commit message and PR title neutral: the Jira key and what changes, never the vulnerability. The write-up stays in the Jira work item, hidden until the fixed version is released; outside reporters are directed to [SECURITY.md](SECURITY.md).
- Keep `README.md` aligned: when a change touches packages, features, or build steps, update `README.md` in the same change.
- Never reference AI agents or assistants in commits or code — no agent names, no `Co-Authored-By` agent trailers, no "generated/assisted by" notes. Commit messages and code must read as the team's own work.
- Exceptions to these conventions are accepted when strictly necessary or when they significantly improve code quality. Justify with a comment where needed.
- All elements (usings, properties, methods, fields, enum members, etc.) are always alphabetically ordered within their respective sections.
- Prefer primary constructors whenever possible — not limited to DI services. A parameter needing a light transformation still qualifies: capture it and derive a field. Fall back to a classic constructor only when the body needs real logic that can't be expressed as a field initializer.
- Keep code clean: remove unused variables, dead code, and redundant imports.
- Don't extract a private helper method for logic used in a single place — inline it. Reserve helpers for code shared by two or more call sites (or when extraction materially clarifies an otherwise long, complex method).
- Every source file starts with the standard LGPL-3.0 copyright header (`// Copyright 2021-present Etherna SA` … see any existing file).

## Naming

- **Classes/Structs**: PascalCase (`EthernaOpenIdConnectClient`, `LoopbackHttpListener`)
- **Interfaces**: `I` prefix (`IEthernaSignInService`, `IDiscoveryDocumentService`)
- **Async methods**: always `Async` suffix (`GetDiscoveryDocumentAsync`, `SignInAsync`)
- **Properties**: PascalCase (`IsAuthenticated`, `CurrentUser`)
- **Private fields**: `_camelCase` only when backing a same-named property; otherwise plain `camelCase`
- **Primary constructor parameters**: `camelCase` without underscore
- **Constants**: PascalCase (`DefaultFailureContentType`, `DefaultTimeout`); underscore only to disambiguate variants of the same concept (`Role_Dotnet`, `Role_IdentityModel`) — `CA1707` is disabled to allow these
- **Enums**: PascalCase type and members
- **Namespaces**: `Etherna.Authentication.<Module>` (e.g. `Etherna.Authentication.AspNetCore`, `Etherna.Authentication.Native`)
- **Options classes**: `Options` suffix (`EthernaCodeSignInServiceOptions`)

## Code Organization

- One class per file, filename matches class name
- Namespace mirrors folder structure exactly (under the `Etherna.Authentication` root namespace)
- Block-scoped namespaces: `namespace X { ... }` — NOT file-scoped
- Using directives at the top of the file, before the namespace block, always alphabetically ordered and kept to the minimum necessary
- No global usings — each file declares its own imports
- Module-based organization: `AspNetCore/`, `Native/`, `CodeFlow/`, `PasswordFlow/`

## Comments

Principal comments (generally multiline, important):
```csharp
// Capital start, ending period.
// Continued on next line if needed.
```

Secondary/separator comments:
```csharp
//no space, no capital, no ending period
```

Comment only what helps a future reader: non-obvious behavior, intent, or a gotcha. Do **not** write narration of your own reasoning or decisions — that belongs in the commit message / PR description, never in committed code. If the code and section comments already make the intent clear, add nothing.

XML doc comments (`///`) document the public API where they aid understanding (see `AuthenticationBuilderExtensions`); they are not compiler-enforced.

## Member Ordering Within a Class

Use principal-style section comments to delimit groups (singular `// Constructor.` when there is only one), in this order:

```csharp
// Consts.
// Fields.
// Constructors.
// Properties.
// Methods.
// Static methods.
// Protected methods.
// Helpers.
```

## Class Design

- `sealed` for concrete implementations (`LoopbackHttpListener`)
- `abstract` for flow base classes
- Primary constructors everywhere the constructor is a simple assignment:
  ```csharp
  public class EthernaOpenIdConnectClient(
      IDiscoveryDocumentService discoveryDocumentService,
      IEthernaSignInService ethernaSignInService,
      IUserTokenManagementService userTokenManagementService)
      : EthernaOpenIdConnectClientBase(discoveryDocumentService)
  {
  }
  ```
- Protected override pattern for hook methods
- Try-pattern methods return nullable: `Task<string?> TryGetUserIdAsync()`

## Async Patterns

- Always suffix with `Async`
- `CancellationToken cancellationToken = default` as the optional last parameter for new code (non-nullable, `default` — not `CancellationToken? = null`); implementations of the Duende interfaces keep the interface's `ct` parameter name
- Return `Task` or `Task<T>`, never `async void`
- **Always use `ConfigureAwait(false)`** — this is a library
- `Task.CompletedTask` for no-op implementations
- `TaskCompletionSource<T>` for async coordination

## Null Handling

- Nullable reference types enabled (`<Nullable>enable</Nullable>`)
- `ArgumentNullException.ThrowIfNull(param)` for parameter validation
- `is null` / `is not null` (not `== null`)
- Prefer `null` over `default` wherever the type admits it: optional parameter defaults, late-init member initializers (`= null!`, not `= default!`), returns and assignments. Keep `default` only where `null` can't apply: non-nullable value types (e.g. `CancellationToken cancellationToken = default`) and unconstrained generic type parameters.
- `??` and `??=` operators; `??` with throw: `httpContext ?? throw new InvalidOperationException()`
- `ClaimsPrincipal?` for potentially unauthenticated contexts

## Formatting

- Allman braces (opening brace on new line)
- 4-space indentation (2 spaces in `.csproj` files, per `.editorconfig`)
- Expression-bodied members for simple delegations
- LINQ method chains: one operation per line, aligned
- Blank line between member sections

## C# Language Features

- Pattern matching: `is`, `is not`, type patterns, property patterns
- Prefer a property pattern over a chain of `&&` that combines a type/null check with member accesses: it expresses the condition as a single declarative "shape" the value must match. This applies also to pure boolean member chains on the same value, with no type/null check involved: `field is { IsInitOnly: false, IsLiteral: false }`, not `!field.IsInitOnly && !field.IsLiteral`
- Switch expressions for multi-branch returns
- Primary constructors everywhere applicable
- Collection expressions: `[]`, `[..spread]`
- Prefer collection expressions over constructors to initialize any collection: `[]` not `new()`, `["a", "b"]` not `new List<string> { "a", "b" }`. Use a constructor only when a collection expression can't express the intent (e.g. presizing capacity with `new List<T>(capacity)`).
- Target-typed `new()` when type is clear from context (for non-collection types)
- Lock fields: prefer the dedicated `System.Threading.Lock` type (.NET 9+) over a plain `object` — more expressive, and the compiler enforces correct `lock` usage on it.

## LINQ

- Method syntax preferred over query syntax
- Query syntax only for complex join/groupby with multiple `from` clauses
- Fluent chaining, one operation per line for readability

## Dependency Injection

- Constructor injection exclusively
- Extension methods for registration: on `AuthenticationBuilder` (`AddEthernaOpenIdConnect`) and on `IServiceCollection` (`AddEthernaOidcClient`)
- `AddSingleton` for the native sign-in services, token store, and discovery document service; `AddScoped` for the ASP.NET Core `EthernaOpenIdConnectClient` (user claims cache); `AddTransient` for `LocalUserAccessTokenRetriever`
- `IOptions<T>` for configuration
- `IHttpClientFactory` for HTTP clients
