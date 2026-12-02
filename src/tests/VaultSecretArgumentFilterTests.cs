using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Routing;
using Sufficit.Identity.Management.Controllers;
using Xunit;

namespace Sufficit.Identity.Tests;

public sealed class VaultSecretArgumentFilterTests
{
    [Fact]
    public void Oversized_value_answers_400_with_reason_and_field()
    {
        var context = Context(new ArgumentException(
            "Secret value exceeds the 16 KiB limit.", "value"));

        new VaultSecretArgumentFilterAttribute().OnException(context);

        Assert.True(context.ExceptionHandled);
        var result = Assert.IsType<ObjectResult>(context.Result);
        Assert.Equal(StatusCodes.Status400BadRequest, result.StatusCode);
        var details = Assert.IsType<ProblemDetails>(result.Value);
        Assert.Equal("Secret value exceeds the 16 KiB limit.", details.Detail);
        Assert.Equal("vault_secret_invalid", details.Extensions["reasonCode"]);
        Assert.Equal("value", details.Extensions["field"]);
        Assert.Equal("/api/vault/secrets/example/item", details.Instance);
    }

    [Fact]
    public void Other_failures_stay_unhandled()
    {
        var context = Context(new InvalidOperationException("store unavailable"));

        new VaultSecretArgumentFilterAttribute().OnException(context);

        Assert.False(context.ExceptionHandled);
        Assert.Null(context.Result);
    }

    [Fact]
    public void Vault_controller_declares_the_filter()
    {
        Assert.NotEmpty(typeof(VaultSecretsController).GetCustomAttributes(
            typeof(VaultSecretArgumentFilterAttribute), inherit: false));
    }

    private static ExceptionContext Context(Exception exception)
    {
        var http = new DefaultHttpContext();
        http.Request.Path = "/api/vault/secrets/example/item";
        return new ExceptionContext(
            new ActionContext(http, new RouteData(), new ActionDescriptor()),
            new List<IFilterMetadata>())
        {
            Exception = exception
        };
    }
}
