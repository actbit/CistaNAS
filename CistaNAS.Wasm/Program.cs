using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.AspNetCore.Components.WebAssembly.Hosting;
using CistaNAS.Wasm;
using CistaNAS.Wasm.Auth;
using CistaNAS.Wasm.Services;
using CistaNAS.Wasm.Services.HttpHandlers;
using Microsoft.AspNetCore.Components;

var builder = WebAssemblyHostBuilder.CreateDefault(args);
builder.RootComponents.Add<App>("#app");
builder.RootComponents.Add<HeadOutlet>("head::after");

// ---- 認証 ----
builder.Services.AddScoped<WasmAuthStateProvider>();
builder.Services.AddScoped<AuthenticationStateProvider>(sp => sp.GetRequiredService<WasmAuthStateProvider>());

// ---- HttpClient（AuthHeaderHandler で JWT 自動付与） ----
builder.Services.AddScoped<AuthHeaderHandler>();
builder.Services.AddScoped(sp =>
{
    var handler = sp.GetRequiredService<AuthHeaderHandler>();
    // DelegatingHandler には InnerHandler（実配信ハンドラ）の設定が必要。
    // .NET 10 Blazor WASM では HttpClientHandler がブラウザ fetch にマッピングされる。
    // 未設定だと net_http_handler_not_assigned で全 API 呼び出しが失敗する。
    handler.InnerHandler = new HttpClientHandler();
    // WASM は同一サーバーでホストされるため相対 URL
    return new HttpClient(handler) { BaseAddress = new Uri(sp.GetRequiredService<NavigationManager>().BaseUri) };
});

// ---- API クライアントサービス ----
builder.Services.AddScoped<VolumeApiClient>();
builder.Services.AddScoped<FileApiClient>();
builder.Services.AddScoped<AuthApiClient>();
builder.Services.AddScoped<BrowserAuthenticationService>();
builder.Services.AddScoped<BrowserServingProfile>();
builder.Services.AddScoped<BrowserV8PreviewSettings>();
builder.Services.AddScoped<BrowserV8ExplicitExport>();
builder.Services.AddScoped<AccountApiClient>();
builder.Services.AddScoped<E2eeApiClient>();
builder.Services.AddScoped<E2eeFileTransferService>();
builder.Services.AddScoped<GroupApiClient>();
builder.Services.AddScoped<EncryptionSettingsClient>();
builder.Services.AddScoped<ApplicationUpdateApiClient>();
builder.Services.AddScoped<AutoBackupApiClient>();
builder.Services.AddScoped<ClientVolumeMountService>();
builder.Services.AddScoped<E2eeInterop>();
builder.Services.AddScoped<E2eeKeyResolverService>();

var host = builder.Build();

// Discard legacy persisted tokens; a new page starts signed out.
var auth = host.Services.GetRequiredService<WasmAuthStateProvider>();
await auth.InitializeRamSessionAsync();

await host.RunAsync();
