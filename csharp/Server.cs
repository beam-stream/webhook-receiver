namespace WebhookReceiver;

public static class Server
{
    public static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(10);

    // Kestrel serves requests concurrently. The headers must arrive within timeout, and then the body within timeout.
    public static WebApplication Build(Receiver receiver, string url, TimeSpan timeout)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls(url);
        builder.WebHost.ConfigureKestrel(options => options.Limits.RequestHeadersTimeout = timeout);
        var app = builder.Build();
        app.Run(async context =>
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
            deadline.CancelAfter(timeout);
            try
            {
                context.Response.StatusCode = await receiver.Receive(context.Request, deadline.Token);
            }
            catch (Exception)
            {
                // Past the deadline, or the client went away: close the connection without an answer.
                context.Abort();
            }
        });
        return app;
    }
}
