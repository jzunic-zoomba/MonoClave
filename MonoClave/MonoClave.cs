using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Authorization; 
using Microsoft.EntityFrameworkCore;
using System.ComponentModel.DataAnnotations;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using OtpNet;
using Microsoft.Net.Http.Headers;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.RateLimiting;

namespace MonoClave;

// 1. DATA MODELS
public class StoredPassword {
    [Key] public int Id { get; set; } 
    public string VaultId { get; set; } = string.Empty; 
    public string ServiceName { get; set; } = string.Empty;
    public byte[]? EncryptedServiceName { get; set; }
    public byte[]? ServiceNameIV { get; set; }

    public byte[]? EncryptedUsername { get; set; }
    public byte[]? UsernameIV { get; set; }
    public byte[]? EncryptedUrl { get; set; }
    public byte[]? UrlIV { get; set; }
    public byte[] EncryptedPassword { get; set; } = [];
    public byte[]? IV { get; set; }
    
    public string? Encrypted2FASecret { get; set; }
    public bool Is2FAEnabled { get; set; } = false;
    public int FailedTwoFAAttempts { get; set; } = 0;
    public DateTime? LastFailedTwoFAAt { get; set; }
    public int FailedLoginAttempts { get; set; } = 0;
    public DateTime? LastFailedLoginAt { get; set; }
    public string Salt { get; set; } = string.Empty;
    public string EncryptionSalt { get; set; } = string.Empty;
}

public class TwoFactorService(IDataProtectionProvider provider)
{
    private readonly IDataProtector _protector = provider.CreateProtector("Vault2FA");

    public string GenerateSecret()
    {
        var key = KeyGeneration.GenerateRandomKey(20);
        return Base32Encoding.ToString(key);
    }

    public string EncryptSecret(string secret)
    {
        return _protector.Protect(secret);
    }

    public string DecryptSecret(string encryptedSecret)
    {
        return _protector.Unprotect(encryptedSecret);
    }

    public bool VerifyCode(string encryptedSecret, string code)
    {
        var secret = DecryptSecret(encryptedSecret);
        var totp = new Totp(Base32Encoding.ToBytes(secret));
        return totp.VerifyTotp(code, out long _, new VerificationWindow(2, 2));
    }
}

public class AuthHasher(byte[] key)
{
    private readonly byte[] _key = key;

    public byte[] Hash(byte[] authHash)
    {
        using var hmac = new System.Security.Cryptography.HMACSHA256(_key);
        return hmac.ComputeHash(authHash);
    }
}

public class RequireVaultSessionAttribute : ActionFilterAttribute
{
    public override void OnActionExecuting(ActionExecutingContext context)
    {
        var allowAnonymous = context.ActionDescriptor.EndpointMetadata
            .OfType<AllowAnonymousAttribute>()
            .Any();

        if (allowAnonymous) return;

        var session = context.HttpContext.Session;

        // Reject if no vault id present
        if (string.IsNullOrEmpty(session.GetString("AuthenticatedVaultId")))
        {
            context.Result = new UnauthorizedObjectResult("Not authenticated.");
            return;
        }

        context.HttpContext.Items["VaultId"] = session.GetString("AuthenticatedVaultId");
    }
}

public class LoginRequest {
    public string VaultId { get; set; } = string.Empty;
    public string AuthHash { get; set; } = string.Empty;
    public string? TOTPCode { get; set; }
}

public class RegistrationRequest {
    public string VaultId { get; set; } = string.Empty;
    public string AuthHash { get; set; } = string.Empty;
    public string Salt { get; set; } = string.Empty;
    public string EncryptionSalt { get; set; } = string.Empty;
}

public class ChangePasswordRequest {
    public string NewAuthHash { get; set; } = string.Empty;
    public string NewSalt { get; set; } = string.Empty;
    public string NewEncryptionSalt { get; set; } = string.Empty;
    public List<ReEncryptedEntry> ReEncryptedEntries { get; set; } = [];
}

public class ReEncryptedEntry {
    public int Id { get; set; }
    public byte[]? EncryptedServiceName { get; set; }
    public byte[]? ServiceNameIV { get; set; }
    public byte[]? EncryptedUsername { get; set; }
    public byte[]? UsernameIV { get; set; }
    public byte[]? EncryptedUrl { get; set; }
    public byte[]? UrlIV { get; set; }
    public byte[] EncryptedPassword { get; set; } = [];
    public byte[]? IV { get; set; }
}

// 2. DATABASE CONTEXT
public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options) {
    public DbSet<StoredPassword> Passwords => Set<StoredPassword>();
     protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        var e = modelBuilder.Entity<StoredPassword>();
        e.Property(p => p.EncryptedPassword).HasColumnType("BLOB");
        e.Property(p => p.IV).HasColumnType("BLOB");
        e.Property(p => p.EncryptedServiceName).HasColumnType("BLOB");
        e.Property(p => p.ServiceNameIV).HasColumnType("BLOB");
        e.Property(p => p.EncryptedUsername).HasColumnType("BLOB");
        e.Property(p => p.UsernameIV).HasColumnType("BLOB");
        e.Property(p => p.EncryptedUrl).HasColumnType("BLOB");
        e.Property(p => p.UrlIV).HasColumnType("BLOB");
    }
}

// 3. THE API CONTROLLER
[ApiController]
[Route("api/vault")]
[RequireVaultSession]
[EnableRateLimiting("adaptive")]
public class VaultController(AppDbContext db, TwoFactorService twoFA, VaultIdHasher hasher, AuthHasher authHasher) : ControllerBase
{
    private readonly AppDbContext _db = db;
    private readonly TwoFactorService _twoFA = twoFA;
    private readonly VaultIdHasher _hasher = hasher;
    private readonly AuthHasher _authHasher = authHasher;

    private string VaultId => HttpContext.Items["VaultId"] as string
        ?? throw new InvalidOperationException("VaultId missing — did you forget [RequireVaultSession]?");


    [HttpGet("2fa/status")]
    public async Task<IActionResult> Get2FAStatus()
    {
        var config = await _db.Passwords.FirstOrDefaultAsync(p =>
            p.VaultId == VaultId && p.ServiceName == "__CONFIG__");

        if (config == null) return NotFound("Vault not found.");

        return Ok(new { enabled = config.Is2FAEnabled });
    }

    [HttpPost("2fa/setup")]
    public async Task<IActionResult> Setup2FA()
    {
        var user = await _db.Passwords.FirstOrDefaultAsync(p => p.VaultId == VaultId && p.ServiceName == "__CONFIG__");
        if (user == null) return NotFound("Vault not found.");

        var secret = _twoFA.GenerateSecret();

        user.Encrypted2FASecret = _twoFA.EncryptSecret(secret);

        await _db.SaveChangesAsync();

        return Ok(new { Secret = secret });
    }
    
    [HttpPost("2fa/verify")]
    public async Task<IActionResult> Verify2FA([FromBody] string code)
    {
        var user = await _db.Passwords.FirstOrDefaultAsync(p =>
            p.VaultId == VaultId && p.ServiceName == "__CONFIG__");

        if (user == null) return NotFound();
        if (user.Encrypted2FASecret == null)
            return BadRequest("2FA is not configured");

        if (!_twoFA.VerifyCode(user.Encrypted2FASecret, code))
            return Unauthorized("Invalid 2FA code.");

        user.Is2FAEnabled = true;
        await _db.SaveChangesAsync();
        return Ok("2FA enabled successfully.");
    }

    [HttpPost("2fa/disable")]
    public async Task<IActionResult> Disable2FA()
    {
        var config = await _db.Passwords.FirstOrDefaultAsync(p =>
            p.VaultId == VaultId && p.ServiceName == "__CONFIG__");

        if (config == null) return NotFound("Vault not found.");

        config.Is2FAEnabled = false;
        config.Encrypted2FASecret = null;
        await _db.SaveChangesAsync();

        return Ok();
    }

    [AllowAnonymous]
    [HttpPost("setup")]
    public async Task<IActionResult> Setup([FromBody] RegistrationRequest request)
    {
        var hashedId = _hasher.Hash(request.VaultId);
        if (await _db.Passwords.AnyAsync(p => p.VaultId == hashedId && p.ServiceName == "__CONFIG__"))
            return BadRequest("Vault name already exists.");

        byte[] incomingHash = Convert.FromBase64String(request.AuthHash);
        HttpContext.Session.Clear();
        try
        {
            var serverHash = _authHasher.Hash(incomingHash);

            _db.Passwords.Add(new StoredPassword {
                VaultId = hashedId,
                ServiceName = "__CONFIG__",
                EncryptedPassword = serverHash,
                Salt = request.Salt,
                EncryptionSalt = request.EncryptionSalt
            });

            await _db.SaveChangesAsync();
            HttpContext.Session.SetString("AuthenticatedVaultId", hashedId);
            return Ok();
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(incomingHash);
        }
    }
    private static readonly TimeSpan GetSaltMinDuration = TimeSpan.FromMilliseconds(150);

    [AllowAnonymous]
    [HttpGet("get-salt")]
    public async Task<IActionResult> GetSalt([FromQuery] string vaultId)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();

        var hashedId = _hasher.Hash(vaultId);

        var config = await _db.Passwords.FirstOrDefaultAsync(p =>
            p.VaultId == hashedId && p.ServiceName == "__CONFIG__");

        IActionResult result;

        if (config == null || string.IsNullOrEmpty(config.Salt))
        {
            var (fakeAuth, fakeEnc) = _hasher.GenerateFakeSalts(vaultId);
            result = Ok(new { salt = fakeAuth, encryptionSalt = fakeEnc });
        }
        else
        {
            result = Ok(new { salt = config.Salt, encryptionSalt = config.EncryptionSalt });
        }

        // Pad both branches to the same minimum wall-clock time to prevent
        // timing-based vault enumeration (real DB hit vs. fake salt generation).
        sw.Stop();
        var remaining = GetSaltMinDuration - sw.Elapsed;
        if (remaining > TimeSpan.Zero)
            await Task.Delay(remaining);

        return result;
    }
    private const int MaxFailedAttempts = 3;
    private static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(5);

    private static bool IsLocked(StoredPassword user)
    {
        if (user.FailedLoginAttempts < MaxFailedAttempts) return false;

        // If the last failure was more than `LockoutDuration` ago, reset counter
        if (!user.LastFailedLoginAt.HasValue ||
            DateTime.UtcNow - user.LastFailedLoginAt.Value > LockoutDuration)
        {
            user.FailedLoginAttempts = 0;
            user.LastFailedLoginAt = null;
            return false;
        }

        return true;
    }

    private static bool IsTwoFALocked(StoredPassword user)
    {
        if (user.FailedTwoFAAttempts < MaxFailedAttempts) return false;

        if (!user.LastFailedTwoFAAt.HasValue ||
            DateTime.UtcNow - user.LastFailedTwoFAAt.Value > LockoutDuration)
        {
            user.FailedTwoFAAttempts = 0;
            user.LastFailedTwoFAAt = null;
            return false;
        }

        return true;
    }

    [AllowAnonymous]
    [HttpPost("login")]
    public async Task<IActionResult> Login([FromBody] LoginRequest request)
    {
        var hashedId = _hasher.Hash(request.VaultId);
        var config = await _db.Passwords.FirstOrDefaultAsync(p => 
            p.VaultId == hashedId && p.ServiceName == "__CONFIG__");
        
        if (config == null)
    {
        var dummy = new byte[32];
        var dummyIncoming = _authHasher.Hash(Convert.FromBase64String(request.AuthHash));
        System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(dummyIncoming, dummy);
        return Unauthorized("Invalid Credentials");
    }

        // Convert to byte array for sensitive handling
        byte[] incomingHash = Convert.FromBase64String(request.AuthHash);
        byte[] incomingHmac = _authHasher.Hash(incomingHash);
        
        try {
            if (IsLocked(config))
            {
                var remaining = LockoutDuration - (DateTime.UtcNow - config.LastFailedLoginAt!.Value);
                return StatusCode(429, new {
                    Message = $"Too many attempts. Try again in {remaining.Minutes}m{remaining.Seconds}s.",
                    SecondsRemaining = (int)remaining.TotalSeconds
                });
            }
            
            bool isValid = System.Security.Cryptography.CryptographicOperations
                .FixedTimeEquals(incomingHmac, config.EncryptedPassword);
            
            if (!isValid) { 
                // Log failed login attempt
                config.FailedLoginAttempts++;
                config.LastFailedLoginAt = DateTime.UtcNow;
                await _db.SaveChangesAsync();

                return Unauthorized("Invalid Credentials");
            }
            
            if (config.Is2FAEnabled)
            {
                    HttpContext.Session.SetString("PendingTwoFAVaultId", hashedId);
                    return StatusCode(428, "2FA Code Required.");
            }

            // Successful login – reset counter
            config.FailedLoginAttempts = 0;
            config.LastFailedLoginAt = null;
            await _db.SaveChangesAsync();

            HttpContext.Session.SetString("AuthenticatedVaultId", hashedId);
            return Ok();
        }
        finally {
            // Force the RAM to be zeroed out immediately after comparison
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(incomingHash);
        }
    }

    [HttpPost("verify-password")]
    public async Task<IActionResult> VerifyPassword([FromBody] LoginRequest request)
    {
        // Only callable from an authenticated session — VaultId comes from session, not body
        var config = await _db.Passwords.FirstOrDefaultAsync(p =>
            p.VaultId == VaultId && p.ServiceName == "__CONFIG__");

        if (config == null) return NotFound();

        if (IsLocked(config))
        {
            var remaining = LockoutDuration - (DateTime.UtcNow - config.LastFailedLoginAt!.Value);
            return StatusCode(429, new { SecondsRemaining = (int)remaining.TotalSeconds });
        }

        byte[] incomingHash = Convert.FromBase64String(request.AuthHash);
        try
        {
            byte[] incomingHmac = _authHasher.Hash(incomingHash);
            bool isValid = System.Security.Cryptography.CryptographicOperations
                .FixedTimeEquals(incomingHmac, config.EncryptedPassword);

            if (!isValid)
            {
                config.FailedLoginAttempts++;
                config.LastFailedLoginAt = DateTime.UtcNow;
                await _db.SaveChangesAsync();
                return Unauthorized();
            }

            // No session mutation — just confirm validity
            return Ok();
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(incomingHash);
        }
    }

    [AllowAnonymous]
    [HttpPost("2fa/complete")]
    public async Task<IActionResult> CompleteTwoFA([FromBody] string code)
    {
        var pendingVaultId = HttpContext.Session.GetString("PendingTwoFAVaultId");
        if (string.IsNullOrEmpty(pendingVaultId))
            return Unauthorized("No pending 2FA session.");

        var config = await _db.Passwords.FirstOrDefaultAsync(p =>
            p.VaultId == pendingVaultId && p.ServiceName == "__CONFIG__");

        if (config == null || !config.Is2FAEnabled || config.Encrypted2FASecret == null)
            return Unauthorized("Invalid session state.");

        // Check the DB-persisted counter, not the session
        if (IsTwoFALocked(config))
        {
            HttpContext.Session.Clear();
            var remaining = LockoutDuration - (DateTime.UtcNow - config.LastFailedTwoFAAt!.Value);
            return StatusCode(429, new { SecondsRemaining = (int)remaining.TotalSeconds });
        }

        if (!_twoFA.VerifyCode(config.Encrypted2FASecret, code))
        {
            config.FailedTwoFAAttempts++;
            config.LastFailedTwoFAAt = DateTime.UtcNow;
            await _db.SaveChangesAsync();
            return Unauthorized("Invalid 2FA code.");
        }

        // Success — reset both counters independently
        config.FailedTwoFAAttempts = 0;
        config.LastFailedTwoFAAt = null;
        config.FailedLoginAttempts = 0;
        config.LastFailedLoginAt = null;
        HttpContext.Session.Remove("PendingTwoFAVaultId");
        await _db.SaveChangesAsync();

        HttpContext.Session.SetString("AuthenticatedVaultId", pendingVaultId);
        return Ok();
    }

    [HttpPost("logout")]
    public IActionResult Logout()
    {
        HttpContext.Session.Clear();

        Response.Cookies.Delete(".AspNetCore.Session", new CookieOptions
        {
            HttpOnly = true,
            Secure   = true,
            SameSite = Microsoft.AspNetCore.Http.SameSiteMode.Strict,
            Path     = "/"
        });

        return Ok("Logged out.");
    }

    [HttpPost("save")]
    public async Task<IActionResult> Save([FromBody] StoredPassword entry)
    {
        if (entry.ServiceName == "__CONFIG__") return BadRequest();
        entry.VaultId = VaultId;
        
        // 1. Simple length validation for the ServiceName (still a string)
        //if (entry.ServiceName.Length > 100)
        //  return BadRequest("Input too long.");

        // 2. Remove any potential HTML tags from the ServiceName
    //    entry.ServiceName = System.Net.WebUtility.HtmlEncode(entry.ServiceName);
        entry.ServiceName = "__ENTRY__"; // sentinel so List() filter still works
 
        _db.Passwords.Add(entry);
        await _db.SaveChangesAsync();
        return Ok();
    }

    [HttpGet("list")]
    public async Task<ActionResult<IEnumerable<StoredPassword>>> List()
    {
        // Filter by the specific VaultId so users only see their own data
        return await _db.Passwords
            .Where(p => p.VaultId == VaultId && p.ServiceName != "__CONFIG__")
            .ToListAsync();
    }

    [HttpPut("update/{id}")]
    public async Task<IActionResult> Update(int id, [FromBody] StoredPassword update)
    {
        var entry = await _db.Passwords.FindAsync(id);
        if (entry == null || entry.VaultId != VaultId) return NotFound();
        entry.EncryptedServiceName = update.EncryptedServiceName;
        entry.ServiceNameIV = update.ServiceNameIV;
        entry.ServiceName = "__ENTRY__";
        entry.EncryptedUsername = update.EncryptedUsername;
        entry.UsernameIV = update.UsernameIV;
        entry.EncryptedUrl = update.EncryptedUrl;
        entry.UrlIV = update.UrlIV;
        
        // Only update encryption fields if a new password was provided
        if (update.EncryptedPassword != null && update.EncryptedPassword.Length > 0)
        {
            entry.EncryptedPassword = update.EncryptedPassword;
            entry.IV = update.IV;
        }

        await _db.SaveChangesAsync();
        return Ok();
    }
        [HttpDelete("delete/{id}")]
        public async Task<IActionResult> Delete(int id)
    {
        // Important: We find the entry AND verify the VaultId matches to prevent 
        // users from deleting entries in vaults they don't own.
        var entry = await _db.Passwords.FirstOrDefaultAsync(p => p.Id == id && p.VaultId == VaultId);
        
        if (entry == null) return NotFound("Entry not found or unauthorized.");

        _db.Passwords.Remove(entry);
        await _db.SaveChangesAsync();
        return Ok();
    }
        [HttpDelete("delete-all")]
    public async Task<IActionResult> DeleteAll()
    {
        var entries = _db.Passwords.Where(p => p.VaultId == VaultId && p.ServiceName != "__CONFIG__");
        _db.Passwords.RemoveRange(entries);
        await _db.SaveChangesAsync();
        return Ok();
    }
    [HttpDelete("delete-vault")]
    public async Task<IActionResult> DeleteVault()
    {
        // 1. Find all passwords and configuration entries for this VaultId
        var allVaultData = _db.Passwords.Where(p => p.VaultId == VaultId);

        if (!allVaultData.Any()) {
            return NotFound("Vault not found.");
        }

        // 2. Remove everything from the database
        _db.Passwords.RemoveRange(allVaultData);
        await _db.SaveChangesAsync();

        // 3. Optional: If you use PRAGMA secure_delete = ON (which you have in Program.cs),
        // SQLite will now overwrite these deleted bytes with zeroes.
        return Ok(new { message = "Vault permanently destroyed." });
    }

    [HttpPost("change-password")]
    public async Task<IActionResult> ChangePassword([FromBody] ChangePasswordRequest request)
    {
        var config = await _db.Passwords.FirstOrDefaultAsync(p =>
            p.VaultId == VaultId && p.ServiceName == "__CONFIG__");

        if (config == null) return NotFound("Vault not found.");

        // Fetch all entries that belong to this vault
        var entries = await _db.Passwords
            .Where(p => p.VaultId == VaultId && p.ServiceName != "__CONFIG__")
            .ToListAsync();

        // Verify client sent re-encrypted data for every entry
        if (entries.Count != request.ReEncryptedEntries.Count)
            return BadRequest("Entry count mismatch — re-encryption incomplete.");

        var entryIndex = entries.ToDictionary(e => e.Id);

        foreach (var updated in request.ReEncryptedEntries)
        {
            if (!entryIndex.TryGetValue(updated.Id, out var entry))
                return BadRequest($"Unknown entry ID {updated.Id}.");

            entry.EncryptedServiceName = updated.EncryptedServiceName;
            entry.ServiceNameIV        = updated.ServiceNameIV;
            entry.EncryptedUsername    = updated.EncryptedUsername;
            entry.UsernameIV           = updated.UsernameIV;
            entry.EncryptedUrl         = updated.EncryptedUrl;
            entry.UrlIV                = updated.UrlIV;
            entry.EncryptedPassword    = updated.EncryptedPassword;
            entry.IV                   = updated.IV;
        }

        // Update the config row with the new auth hash and salts
        var newServerHash = _authHasher.Hash(Convert.FromBase64String(request.NewAuthHash));
        config.EncryptedPassword = newServerHash;
        config.Salt              = request.NewSalt;
        config.EncryptionSalt    = request.NewEncryptionSalt;

        await _db.SaveChangesAsync();
        return Ok();
    }
    /*public class VaultIdHasher
    {
        private readonly byte[] _key;
        public VaultIdHasher(byte[] key) => _key = key;
        public string Hash(string vaultId) => KeyDeriver.HashVaultId(vaultId, _key);
    }*/
    }
    public class VaultIdHasher(byte[] key)
    {
        private readonly byte[] _key = key;

        public string Hash(string vaultId)
        {
            using var hmac = new System.Security.Cryptography.HMACSHA256(_key);
            return Convert.ToBase64String(hmac.ComputeHash(Encoding.UTF8.GetBytes(vaultId)));
        }

        // Fake salts are derived inside the class — key bytes never leave
        public (string FakeAuthSalt, string FakeEncSalt) GenerateFakeSalts(string vaultId)
        {
            using var hmac = new System.Security.Cryptography.HMACSHA256(_key);
            var fakeAuth = hmac.ComputeHash(System.Text.Encoding.UTF8.GetBytes("auth:" + vaultId));
            var fakeEnc  = hmac.ComputeHash(System.Text.Encoding.UTF8.GetBytes("enc:"  + vaultId));
            return (
                Convert.ToHexString(fakeAuth)[..32].ToLower(),
                Convert.ToHexString(fakeEnc)[..32].ToLower()
            );
        }
    }
// 4. THE ENTRY POINT
public class Program {
    public static void Main(string[] args) {
        var builder = WebApplication.CreateBuilder(args);
        var hmacKeyBase64 = builder.Configuration["VAULT_ID_HMAC_KEY"]
            ?? throw new Exception("VAULT_ID_HMAC_KEY not set");
        var authHmacKeyBase64 = builder.Configuration["AUTH_HMAC_KEY"]
            ?? throw new Exception("AUTH_HMAC_KEY not set");
        
        builder.Services.AddSingleton(new VaultIdHasher(Convert.FromBase64String(hmacKeyBase64)));
        builder.Services.AddSingleton(new AuthHasher(Convert.FromBase64String(authHmacKeyBase64)));
        builder.Services.AddDbContext<AppDbContext>(options =>
            options.UseSqlite("Data Source=vault.db"));

        builder.Services.AddControllers();
        builder.Services.AddDataProtection().PersistKeysToFileSystem(new DirectoryInfo("/keys")).SetApplicationName("MonoClaveVault");
        builder.Services.AddSingleton<TwoFactorService>();
        builder.Services.AddDistributedMemoryCache(); // backing store for sessions
        builder.Services.AddSession(options => {
            options.IdleTimeout = TimeSpan.FromMinutes(30);
            options.Cookie.HttpOnly = true;       // JS cannot read the cookie
            options.Cookie.IsEssential = true;
            options.Cookie.SameSite = Microsoft.AspNetCore.Http.SameSiteMode.Strict;
            options.Cookie.SecurePolicy = CookieSecurePolicy.Always; // HTTPS only
        });
        builder.Services.Configure<ForwardedHeadersOptions>(options =>
        {
            options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
            options.KnownNetworks.Clear();
            options.KnownProxies.Clear();
        });
        builder.Services.AddRateLimiter(options =>
        {
            options.AddPolicy("adaptive", httpContext =>
            {
                bool isAuthenticated = !string.IsNullOrEmpty(
                    httpContext.Session.GetString("AuthenticatedVaultId"));

                if (isAuthenticated)
                {
                    // Per-session bucket — each vault gets its own limit
                    return RateLimitPartition.GetFixedWindowLimiter(
                        partitionKey: httpContext.Session.Id,
                        factory: _ => new FixedWindowRateLimiterOptions
                        {
                            PermitLimit = 200,
                            Window = TimeSpan.FromMinutes(1),
                            QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
                            QueueLimit = 0
                        });
                }
                else
                {
                    // Per-IP bucket for unauthenticated — brute force protection
                    return RateLimitPartition.GetFixedWindowLimiter(
                        partitionKey: httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                        factory: _ => new FixedWindowRateLimiterOptions
                        {
                            PermitLimit = 30,
                            Window = TimeSpan.FromMinutes(1),
                            QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
                            QueueLimit = 0
                        });
                }
            });

            options.RejectionStatusCode = 429;
        });

        var app = builder.Build();
        app.Use(async (context, next) =>
        {
            context.Response.Headers.ContentSecurityPolicy =
                "default-src 'self'; " +
                "script-src 'self' https://cdn.jsdelivr.net 'wasm-unsafe-eval'; " +
                "connect-src 'self'; " +
                "img-src 'self' data:; " +
                "style-src 'self'; " +
                "font-src 'self'; " +
                "object-src 'none'; " +
                "base-uri 'self'; " +
                "frame-ancestors 'none'; " +
                "form-action 'self'";
            context.Response.Headers[HeaderNames.XContentTypeOptions] = "nosniff";
            context.Response.Headers["Referrer-Policy"] = "no-referrer";
            context.Response.Headers["Permissions-Policy"] = "geolocation=(), microphone=()";

            await next();
        });
        using (var scope = app.Services.CreateScope()) {
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    
            // This creates the database file if it doesn't exist
            db.Database.EnsureCreated();
    
            // This tells SQLite to overwrite deleted data with zeroes immediately.
            // Without this, deleted passwords stay on the disk until overwritten by new data.
            db.Database.ExecuteSqlRaw("PRAGMA secure_delete = ON;");
        }
        app.UseHsts();
        app.UseForwardedHeaders();
        app.UseDefaultFiles();
        app.UseStaticFiles();
        app.UseSession();
        app.UseRateLimiter();
        app.MapControllers();
        app.Run("http://0.0.0.0:5000");
    }
}