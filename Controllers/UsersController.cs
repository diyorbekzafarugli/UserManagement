using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using UserManagement.Data;
using UserManagement.Models;

namespace UserManagement.Controllers;

[Authorize]
public class UsersController : Controller
{
    private readonly AppDbContext _db;

    public UsersController(AppDbContext db)
    {
        _db = db;
    }

    [HttpGet]
    public async Task<IActionResult> Index(string? filter = null)
    {
        var query = _db.Users.AsNoTracking();
        if (!string.IsNullOrWhiteSpace(filter))
        {
            var f = filter.Trim().ToLower();
            query = query.Where(u => u.Name.ToLower().Contains(f) || u.Email.ToLower().Contains(f));
        }

        var users = await query
            .OrderByDescending(u => u.LastLoginAt)
            .ToListAsync();

        ViewBag.Filter = filter;
        return View(users);
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Block(int[] selectedIds)
    {
        if (selectedIds is null || selectedIds.Length == 0)
        {
            TempData["ErrorMessage"] = "No users selected.";
            return RedirectToAction(nameof(Index));
        }

        var users = await _db.Users.Where(u => selectedIds.Contains(u.Id)).ToListAsync();
        foreach (var u in users)
            u.Status = UserStatus.Blocked;

        await _db.SaveChangesAsync();

        int currentId = GetCurrentUserId();
        if (selectedIds.Contains(currentId))
        {
            await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            return RedirectToAction("Login", "Account", new { reason = "unavailable" });
        }

        TempData["StatusMessage"] = $"Blocked {users.Count} user(s).";
        return RedirectToAction(nameof(Index));
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Unblock(int[] selectedIds)
    {
        if (selectedIds is null || selectedIds.Length == 0)
        {
            TempData["ErrorMessage"] = "No users selected.";
            return RedirectToAction(nameof(Index));
        }

        var users = await _db.Users.Where(u => selectedIds.Contains(u.Id)).ToListAsync();
        foreach (var u in users)
        {
            if (u.Status == UserStatus.Blocked)
                u.Status = u.VerificationToken is null ? UserStatus.Active : UserStatus.Unverified;
        }

        await _db.SaveChangesAsync();
        TempData["StatusMessage"] = $"Unblocked {users.Count} user(s).";
        return RedirectToAction(nameof(Index));
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Delete(int[] selectedIds)
    {
        if (selectedIds is null || selectedIds.Length == 0)
        {
            TempData["ErrorMessage"] = "No users selected.";
            return RedirectToAction(nameof(Index));
        }

        var users = await _db.Users.Where(u => selectedIds.Contains(u.Id)).ToListAsync();
        _db.Users.RemoveRange(users);
        await _db.SaveChangesAsync();

        int currentId = GetCurrentUserId();
        if (selectedIds.Contains(currentId))
        {
            await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            return RedirectToAction("Login", "Account", new { reason = "unavailable" });
        }

        TempData["StatusMessage"] = $"Deleted {users.Count} user(s).";
        return RedirectToAction(nameof(Index));
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> DeleteUnverified()
    {
        var unverified = await _db.Users.Where(u => u.Status == UserStatus.Unverified).ToListAsync();
        if (unverified.Count == 0)
        {
            TempData["StatusMessage"] = "No unverified users found.";
            return RedirectToAction(nameof(Index));
        }

        int currentId = GetCurrentUserId();
        bool deletedSelf = unverified.Any(u => u.Id == currentId);

        _db.Users.RemoveRange(unverified);
        await _db.SaveChangesAsync();

        if (deletedSelf)
        {
            await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            return RedirectToAction("Login", "Account", new { reason = "unavailable" });
        }

        TempData["StatusMessage"] = $"Deleted {unverified.Count} unverified user(s).";
        return RedirectToAction(nameof(Index));
    }

    private int GetCurrentUserId() =>
        int.TryParse(User.FindFirstValue(ClaimTypes.NameIdentifier), out var id) ? id : 0;
}