using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using UserManagement.Data;
using UserManagement.Models;

namespace UserManagement;

public class Program
{
    public static void Main(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);

        builder.Services.AddControllersWithViews();

        string rawDbUrl = Environment.GetEnvironmentVariable("DATABASE_URL")
            ?? builder.Configuration.GetConnectionString("DefaultConnection")
            ?? throw new InvalidOperationException("DATABASE_URL is not set.");

        string connString = BuildNpgsqlConnectionString(rawDbUrl);
        builder.Services.AddDbContext<AppDbContext>(options => options.UseNpgsql(connString));

        builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
            .AddCookie(options =>
            {
                options.LoginPath = "/Account/Login";
                options.AccessDeniedPath = "/Account/Login";
            });

        var app = builder.Build();

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            db.Database.Migrate();
        }

        if (!app.Environment.IsDevelopment())
        {
            app.UseExceptionHandler("/Home/Error");
        }

        app.UseStaticFiles();
        app.UseRouting();

        app.UseAuthentication();

        // Требование: перед каждым запросом (кроме Login/Register/VerifyEmail) проверяем, что пользователь существует и не заблокирован
        app.Use(async (context, next) =>
        {
            var path = context.Request.Path.Value ?? "";
            bool isPublic = path.StartsWith("/Account/Login", StringComparison.OrdinalIgnoreCase)
                         || path.StartsWith("/Account/Register", StringComparison.OrdinalIgnoreCase)
                         || path.StartsWith("/Account/VerifyEmail", StringComparison.OrdinalIgnoreCase)
                         || path.StartsWith("/Account/Logout", StringComparison.OrdinalIgnoreCase);

            if (!isPublic && context.User.Identity?.IsAuthenticated == true)
            {
                var idClaim = context.User.FindFirstValue(ClaimTypes.NameIdentifier);
                if (!int.TryParse(idClaim, out int userId))
                {
                    await context.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
                    context.Response.Redirect("/Account/Login");
                    return;
                }

                var db = context.RequestServices.GetRequiredService<AppDbContext>();
                var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == userId);
                if (user is null || user.Status == UserStatus.Blocked)
                {
                    await context.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
                    context.Response.Redirect("/Account/Login?reason=unavailable");
                    return;
                }
            }

            await next();
        });

        app.UseAuthorization();

        app.MapControllerRoute(
            name: "default",
            pattern: "{controller=Users}/{action=Index}/{id?}");

        if (Environment.GetEnvironmentVariable("PORT") is string port)
        {
            app.Urls.Add($"http://0.0.0.0:{port}");
        }

        app.Run();
    }

    public static string BuildNpgsqlConnectionString(string urlOrConn)
    {
        if (!urlOrConn.StartsWith("postgres://", StringComparison.OrdinalIgnoreCase) &&
            !urlOrConn.StartsWith("postgresql://", StringComparison.OrdinalIgnoreCase))
        {
            return urlOrConn;
        }

        var uri = new Uri(urlOrConn);
        var userInfo = uri.UserInfo.Split(':', 2);
        var csb = new NpgsqlConnectionStringBuilder
        {
            Host = uri.Host,
            Port = uri.Port > 0 ? uri.Port : 5432,
            Database = uri.AbsolutePath.TrimStart('/'),
            Username = Uri.UnescapeDataString(userInfo[0]),
            Password = userInfo.Length > 1 ? Uri.UnescapeDataString(userInfo[1]) : "",
            SslMode = SslMode.Require
        };
        return csb.ConnectionString;
    }
}