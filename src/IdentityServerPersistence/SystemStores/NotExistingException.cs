using Meshmakers.Octo.ConstructionKit.Contracts;

namespace IdentityServerPersistence.SystemStores;

[Serializable]
public class NotExistingException : Exception
{
    public NotExistingException()
    {
    }

    public NotExistingException(string message) : base(message)
    {
    }

    public NotExistingException(string message, Exception inner) : base(message, inner)
    {
    }

    public static Exception UserDoesNotExist(string normalizedEmail)
    {
        return new NotExistingException($"User with normalized email '{normalizedEmail}' does not exist.");
    }

    /// <summary>
    ///     The user to update does not exist. The message carries no user id: a user's rtId is its subject, and hosts log
    ///     exception messages. <paramref name="rtId" /> stays in the signature for the callers.
    /// </summary>
    public static Exception UserWithIdDoesNotExist(OctoObjectId rtId)
    {
        return new NotExistingException("The user does not exist.");
    }

    /// <summary>
    ///     A user token does not exist. The message names the login provider and the token name, never the user id (a
    ///     user's rtId is its subject, and hosts log exception messages).
    /// </summary>
    public static Exception UserTokenDoesNotExist(OctoObjectId userRtId, string loginProvider, string name)
    {
        return new NotExistingException(
            $"User token with login provider '{loginProvider}' and name '{name}' does not exist.");
    }

    public static Exception UserWithNameDoesNotExist(string normalizedUserName)
    {
        return new NotExistingException($"User with normalized user name '{normalizedUserName}' does not exist.");
    }

    public static Exception RoleWithIdDoesNotExist(OctoObjectId rtId)
    {
        return new NotExistingException($"Role with id '{rtId}' does not exist.");
    }
}