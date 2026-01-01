namespace WebhookReceiver;

// Remembers the last 1000 event ids. It is safe to use from concurrent requests.
public sealed class SeenIds
{
    public const int Remembered = 1000;
    private readonly LinkedList<string> order = new();
    private readonly HashSet<string> ids = new();
    private readonly object guard = new();

    // Records id and returns whether it was new.
    public bool Mark(string id)
    {
        lock (guard)
        {
            if (!ids.Add(id)) return false;
            order.AddLast(id);
            if (order.Count > Remembered)
            {
                ids.Remove(order.First!.Value);
                order.RemoveFirst();
            }
            return true;
        }
    }

    public void Forget(string id)
    {
        lock (guard)
        {
            if (ids.Remove(id)) order.Remove(id);
        }
    }
}
