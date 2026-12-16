using FluentAssertions;
using Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;
using Xunit;

namespace IdentityServices.UnitTests.Authorization;

/// <summary>AB#7927: who effectively holds the administrator role, judged over direct roles, groups, nested groups and mappings.</summary>
public class RoleGraphTests
{
    private const string Admin = "role-admin";

    private static RoleGraph NewGraph(params string[] users) => new()
    {
        AdminRoleId = Admin,
        UserIds = [.. users]
    };

    [Fact]
    public void Holders_AreDirectHoldersAndMembersOfAGroupWithTheRole_NestedGroupsIncluded()
    {
        var graph = NewGraph("direct", "member", "deep", "plain");
        graph.DirectHolders.Add("direct");
        graph.Groups["top"] = new GroupNode { Users = ["member"], Children = ["inner"] };
        graph.Groups["inner"] = new GroupNode { Roles = [Admin], Users = [] };
        graph.Groups["outer"] = new GroupNode { Children = ["top"], Users = ["deep"] };

        graph.Holders().Should().BeEquivalentTo("direct", "member", "deep");
    }

    [Fact]
    public void Holders_ClientsAndUnknownUsersDoNotCount()
    {
        var graph = NewGraph("real");
        graph.Groups["g"] = new GroupNode { Roles = [Admin], Users = ["gone", "real"], Clients = ["client"] };

        graph.Holders().Should().BeEquivalentTo("real");
    }

    [Fact]
    public void Holders_NeverCountAShadowUserThroughAMappingItsNameSelects()
    {
        var graph = NewGraph("shadowA", "shadowB");
        graph.Mappings["mapA"] = new MappingNode { Roles = [Admin] };
        graph.Mappings["mapB"] = new MappingNode();
        graph.Groups["g"] = new GroupNode { Roles = [Admin], Mappings = ["mapB"] };
        graph.ShadowUserMappings["shadowA"] = ["mapA"];
        graph.ShadowUserMappings["shadowB"] = ["mapB"];

        graph.Holders().Should().BeEmpty(
            "a shadow user's stored name is no proof of the identity a mapping was made for");
    }

    [Fact]
    public void AdministratorMappings_AreTheMappingsGrantingTheRoleDirectlyOrThroughAGroup_WithoutAnyShadowUser()
    {
        var graph = NewGraph();
        graph.Mappings["direct"] = new MappingNode { Roles = [Admin], SourceUser = MappingSourceUser.Exists };
        graph.Mappings["throughGroup"] = new MappingNode { SourceUser = MappingSourceUser.Exists };
        graph.Mappings["plain"] = new MappingNode { SourceUser = MappingSourceUser.Exists };
        graph.Groups["top"] = new GroupNode { Mappings = ["throughGroup"], Children = ["inner"] };
        graph.Groups["inner"] = new GroupNode { Roles = [Admin] };

        graph.AdministratorMappings().Should().BeEquivalentTo("direct", "throughGroup");
        graph.ConfirmedAdministrationPaths().Should().BeEquivalentTo("direct", "throughGroup");

        var after = graph.Clone();
        after.RemoveMapping("direct");
        after.AdministratorMappings().Should().BeEquivalentTo("throughGroup");
    }

    [Fact]
    public void AdministrationPaths_CountAnUnreadableSourceOnlyAsPossible_AndAGoneSourceUserNever()
    {
        var graph = NewGraph();
        graph.Mappings["live"] = new MappingNode { Roles = [Admin], SourceUser = MappingSourceUser.Exists };
        graph.Mappings["deletedSourceUser"] = new MappingNode { Roles = [Admin], SourceUser = MappingSourceUser.Missing };
        graph.Mappings["unreadableSource"] = new MappingNode { Roles = [Admin], SourceUser = MappingSourceUser.Unknown };

        graph.AdministratorMappings().Should().BeEquivalentTo("live", "deletedSourceUser", "unreadableSource");
        graph.ConfirmedAdministrationPaths().Should().BeEquivalentTo("live");
        graph.PossibleAdministrationPaths().Should().BeEquivalentTo("live", "unreadableSource");
        graph.Clone().PossibleAdministrationPaths().Should().BeEquivalentTo("live", "unreadableSource");
    }

    [Fact]
    public void Holders_AShadowUserHoldingTheRoleDirectlyOrThroughItsOwnGroupMembership_Counts()
    {
        var graph = NewGraph("shadowDirect", "shadowMember");
        graph.ShadowUserIds.UnionWith(["shadowDirect", "shadowMember"]);
        graph.DirectHolders.Add("shadowDirect");
        graph.Groups["g"] = new GroupNode { Roles = [Admin], Users = ["shadowMember"] };

        graph.Holders().Should().BeEquivalentTo("shadowDirect", "shadowMember");
    }

    [Fact]
    public void Holders_ACycleOfGroupsTerminates()
    {
        var graph = NewGraph("u");
        graph.Groups["a"] = new GroupNode { Children = ["b"], Users = ["u"] };
        graph.Groups["b"] = new GroupNode { Children = ["a"], Roles = [Admin] };

        graph.Holders().Should().BeEquivalentTo("u");
    }

    [Fact]
    public void WithoutAnAdministratorRole_NobodyHoldsIt()
    {
        var graph = NewGraph("u");
        var withoutRole = new RoleGraph { UserIds = ["u"], DirectHolders = ["u"] };

        withoutRole.Holders().Should().BeEmpty();
        graph.Holders().Should().BeEmpty();
    }

    [Fact]
    public void RemoveGroup_TakesItsReferencesAway()
    {
        var graph = NewGraph("u");
        graph.Groups["parent"] = new GroupNode { Users = ["u"], Children = ["child"] };
        graph.Groups["child"] = new GroupNode { Roles = [Admin] };

        graph.RemoveGroup("child");

        graph.Groups["parent"].Children.Should().BeEmpty();
        graph.Holders().Should().BeEmpty();
    }

    [Fact]
    public void EffectiveRoles_AndTheGroupsReachingASubject_FollowNestedGroups()
    {
        var graph = NewGraph("u");
        graph.Groups["parent"] = new GroupNode { Roles = ["r1"], Users = ["u"], Children = ["child"] };
        graph.Groups["child"] = new GroupNode { Roles = ["r2"] };
        graph.Groups["other"] = new GroupNode { Roles = ["r3"] };

        graph.EffectiveRoles("parent").Should().BeEquivalentTo("r1", "r2");
        graph.GroupsReachingSubject("u", []).Should().BeEquivalentTo("parent", "child");
        graph.GroupsReachingSubject(null, []).Should().BeEmpty();
    }
}
