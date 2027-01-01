using IdentityToMvc.Tests.Infrastructure;

namespace IdentityToMvc.Tests;

/// <summary>
/// Accounts are found by the normalized address, and different characters can normalize to the same letter: the Kelvin
/// sign (U+212A) becomes K. A message with a link must go to the address of the account, never to the one typed into
/// the form, or someone with a look-alike mailbox could take the account over (the flaw of CVE-2026-70175).
/// </summary>
public class AccountEmailAddressTests : IClassFixture<TestAppFactory>
{
    private const string Kelvin = "\u212A";
    private readonly TestAppFactory _factory;

    public AccountEmailAddressTests(TestAppFactory factory) => _factory = factory;

    private static Dictionary<string, string> Email(string email) => new() { ["Input.Email"] = email };

    [Fact]
    public async Task Links_go_to_the_address_of_the_account()
    {
        const string owner = "kim.reset@example.test", lookalike = Kelvin + "im.reset@example.test";
        using var browser = _factory.CreateBrowser();
        await browser.RegisterAsync(owner);
        await browser.GetAsync((await _factory.Mailbox.WaitForAsync(owner)).Link("/ConfirmEmail"));

        // A new password, and a registration with an address that is taken
        using var attacker = _factory.CreateBrowser();
        await attacker.SubmitAsync("/User/Account/ForgotPassword", Email(lookalike));
        await _factory.Mailbox.WaitForAsync(owner, match: m => m.Html.Contains("/ResetPassword"));
        await attacker.RegisterAsync(lookalike);
        await _factory.Mailbox.WaitForAsync(owner, match: m => m.Html.Contains("/ForgotPassword"));
        Assert.Empty(await _factory.Mailbox.SettleAsync(lookalike));
#if (UnlockLink)

        // The link that unlocks the account after failed logins
        for (var i = 0; i < 3; i++)
            await attacker.LoginAsync(lookalike, "Wrong-Password-1!");
        await _factory.Mailbox.WaitForAsync(owner, match: m => m.Html.Contains("/Unlock"));
        Assert.Empty(_factory.Mailbox.For(lookalike));
#endif
    }

    [Fact]
    public async Task A_resent_confirmation_goes_to_the_address_of_the_account()
    {
        const string owner = "kim.resend@example.test", typed = Kelvin + "im.resend@example.test";
        using var browser = _factory.CreateBrowser();
        await browser.RegisterAsync(owner);
        await _factory.Mailbox.WaitForAsync(owner);

        await browser.SubmitAsync("/User/Account/ResendEmailConfirmation", Email(typed));
        await _factory.Mailbox.WaitForAsync(owner, match: m => m.Html.Contains("/ResetPassword"));
        Assert.Empty(await _factory.Mailbox.SettleAsync(typed));
    }
}
