using System.Net;
using System.Net.Mail;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using UserManagement.Data;
using UserManagement.Models;

namespace UserManagement.Controllers;

public class AccountController : Controller
{
    private readonly AppDbContext _db;

    public AccountController(AppDbContext db)
    {
        _db = db;
    }

    [HttpGet]
    public IActionResult Login(string? reason = null)
    {
        if (User.Identity?.IsAuthenticated == true)
            return RedirectToAction("Index", "Users");

        if (reason == "unavailable")
            TempData["ErrorMessage"] = "Your account was blocked or deleted.";

        return View();
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Login(string email, string password)
    {
        var normalizedEmail = (email ?? "").Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(normalizedEmail) || string.IsNullOrEmpty(password))
        {
            ViewBag.Error = "Please enter e-mail and password.";
            return View();
        }

        var user = await _db.Users.FirstOrDefaultAsync(u => u.Email == normalizedEmail);
        if (user is null || !BCrypt.Net.BCrypt.Verify(password, user.PasswordHash))
        {
            ViewBag.Error = "Invalid e-mail or password.";
            return View();
        }

        if (user.Status == UserStatus.Blocked)
        {
            ViewBag.Error = "Your account is blocked.";
            return View();
        }

        user.LastLoginAt = DateTime.UtcNow;
        await _db.SaveChangesAsync();

        await SignInUserAsync(user);
        return RedirectToAction("Index", "Users");
    }

    [HttpGet]
    public IActionResult Register()
    {
        if (User.Identity?.IsAuthenticated == true)
            return RedirectToAction("Index", "Users");

        return View();
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Register(string name, string email, string password)
    {
        var cleanName = (name ?? "").Trim();
        var normalizedEmail = (email ?? "").Trim().ToLowerInvariant();

        if (string.IsNullOrEmpty(cleanName) || string.IsNullOrEmpty(normalizedEmail) || string.IsNullOrEmpty(password))
        {
            ViewBag.Error = "All fields are required (any non-empty password is allowed).";
            return View();
        }

        var token = Guid.NewGuid().ToString("N");
        var user = new User
        {
            Name = cleanName,
            Email = normalizedEmail,
            PasswordHash = BCrypt.Net.BCrypt.HashPassword(password),
            Status = UserStatus.Unverified,
            CreatedAt = DateTime.UtcNow,
            LastLoginAt = DateTime.UtcNow,
            VerificationToken = token
        };

        try
        {
            _db.Users.Add(user);
            await _db.SaveChangesAsync();
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException pg && pg.SqlState == PostgresErrorCodes.UniqueViolation)
        {
            ViewBag.Error = "A user with this e-mail already exists.";
            return View();
        }

        var verifyUrl = Url.Action("VerifyEmail", "Account", new { token }, Request.Scheme, Request.Host.Value);
        _ = Task.Run(() => SendVerificationEmailAsync(normalizedEmail, cleanName, verifyUrl!));

        await SignInUserAsync(user);
        TempData["VerifyUrl"] = verifyUrl;
        TempData["StatusMessage"] = "Registration successful! A confirmation e-mail has been sent.";
        return RedirectToAction("Index", "Users");
    }

    [HttpGet]
    public async Task<IActionResult> VerifyEmail(string token)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            TempData["ErrorMessage"] = "Invalid verification link.";
            return RedirectToAction("Login");
        }

        var user = await _db.Users.FirstOrDefaultAsync(u => u.VerificationToken == token);
        if (user is null)
        {
            TempData["ErrorMessage"] = "Verification token not found or already used.";
            return RedirectToAction("Login");
        }

        if (user.Status == UserStatus.Unverified)
        {
            user.Status = UserStatus.Active;
        }
        user.VerificationToken = null;
        await _db.SaveChangesAsync();

        TempData["StatusMessage"] = "E-mail verified successfully!";
        return User.Identity?.IsAuthenticated == true
            ? RedirectToAction("Index", "Users")
            : RedirectToAction("Login");
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Logout()
    {
        await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        return RedirectToAction("Login");
    }

    private async Task SignInUserAsync(User user)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, user.Id.ToString()),
            new(ClaimTypes.Name, user.Name),
            new(ClaimTypes.Email, user.Email)
        };
        var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
        await HttpContext.SignInAsync(
            CookieAuthenticationDefaults.AuthenticationScheme,
            new ClaimsPrincipal(identity));
    }

    private static async Task SendVerificationEmailAsync(string toEmail, string name, string verifyUrl)
    {
        var smtpUser = Environment.GetEnvironmentVariable("SMTP_USER");
        var smtpPass = Environment.GetEnvironmentVariable("SMTP_PASS");
        if (string.IsNullOrWhiteSpace(smtpUser) || string.IsNullOrWhiteSpace(smtpPass))
            return;

        using var client = new SmtpClient("smtp.gmail.com", 587)
        {
            Credentials = new NetworkCredential(smtpUser, smtpPass),
            EnableSsl = true
        };
        var mail = new MailMessage(smtpUser, toEmail)
        {
            Subject = "Verify your account — UserManagement",
            Body = $"Hello {name},\n\nClick the link below to verify your e-mail:\n{verifyUrl}\n"
        };
        await client.SendMailAsync(mail);
    }
}