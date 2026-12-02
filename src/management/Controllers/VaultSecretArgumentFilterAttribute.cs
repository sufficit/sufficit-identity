using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;

namespace Sufficit.Identity.Management.Controllers;

/// <summary>
/// The secret store rejects a malformed name, context or value with
/// <see cref="ArgumentException"/>. On the Vault API that is the caller's
/// mistake, so it answers 400 with the reason instead of an opaque 500.
/// Scoped to the Vault controller: elsewhere an argument error is a defect.
/// </summary>
[AttributeUsage(AttributeTargets.Class)]
internal sealed class VaultSecretArgumentFilterAttribute : ExceptionFilterAttribute
{
    public const string ReasonCode = "vault_secret_invalid";

    public override void OnException(ExceptionContext context)
    {
        if (context.Exception is not ArgumentException argument)
        {
            return;
        }

        var details = new ProblemDetails
        {
            Status = StatusCodes.Status400BadRequest,
            Title = "Invalid Vault secret request",
            Detail = Detail(argument),
            Instance = context.HttpContext.Request.Path
        };
        details.Extensions["reasonCode"] = ReasonCode;
        details.Extensions["correlationId"] = context.HttpContext.TraceIdentifier;
        if (!string.IsNullOrWhiteSpace(argument.ParamName))
        {
            details.Extensions["field"] = argument.ParamName;
        }

        context.Result = new ObjectResult(details)
        {
            StatusCode = StatusCodes.Status400BadRequest
        };
        context.ExceptionHandled = true;
    }

    // ArgumentException.Message appends " (Parameter 'x')"; the field carries that.
    private static string Detail(ArgumentException argument)
    {
        var message = argument.Message;
        var suffix = message.LastIndexOf(" (Parameter '", StringComparison.Ordinal);
        return suffix > 0 ? message[..suffix] : message;
    }
}
