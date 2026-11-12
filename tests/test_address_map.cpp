// Client address map: host mapping and endpoint aliases (a server reached through a tunnel hostname).
#include <LemonadeNexus/Network/AddressMap.hpp>

#include <gtest/gtest.h>

using nexus::network::AddressMap;

class AddressMapTest : public ::testing::Test {
protected:
    void TearDown() override { AddressMap::set({}); }
};

TEST_F(AddressMapTest, EmptyMapChangesNothing) {
    AddressMap::set({});
    EXPECT_EQ(AddressMap::host("w1.example.lan"), "w1.example.lan");
    EXPECT_EQ(AddressMap::endpoint("192.168.1.10:9841"), "192.168.1.10:9841");
    auto [h, p] = AddressMap::dial("w1.example.lan", 9821);
    EXPECT_EQ(h, "w1.example.lan");
    EXPECT_EQ(p, 9821);
}

TEST_F(AddressMapTest, AliasDialsTheTunnelHostnameOnlyForThatEndpoint) {
    AddressMap::set({{"w1.example.lan:9821", "nexus.example.com:443"}});
    auto [h, p] = AddressMap::dial("w1.example.lan", 9821);
    EXPECT_EQ(h, "nexus.example.com");
    EXPECT_EQ(p, 443);
    // Another port of the same host, and other servers, are not aliased.
    auto [h2, p2] = AddressMap::dial("w1.example.lan", 9831);
    EXPECT_EQ(h2, "w1.example.lan");
    EXPECT_EQ(p2, 9831);
    auto [h3, p3] = AddressMap::dial("w2.example.lan", 9822);
    EXPECT_EQ(h3, "w2.example.lan");
    EXPECT_EQ(p3, 9822);
    // An alias key never changes the host map used for UDP endpoints.
    EXPECT_EQ(AddressMap::host("w1.example.lan"), "w1.example.lan");
    EXPECT_EQ(AddressMap::endpoint("w1.example.lan:9821"), "w1.example.lan:9821");
}

TEST_F(AddressMapTest, HostMapAndAliasTogether) {
    AddressMap::set({{"192.168.1.10", "100.64.0.7"}, {"w1.example.lan:9821", "nexus.example.com:443"}});
    EXPECT_EQ(AddressMap::endpoint("192.168.1.10:9841"), "100.64.0.7:9841");
    EXPECT_EQ(AddressMap::dial("w1.example.lan", 9821).first, "nexus.example.com");
}

TEST_F(AddressMapTest, MalformedAliasIsIgnored) {
    for (const char* bad : {"nexus.example.com", ":443", "nexus.example.com:", "nexus.example.com:0",
                            "nexus.example.com:70000", "nexus.example.com:abc"}) {
        AddressMap::set({{"w1.example.lan:9821", bad}});
        auto [h, p] = AddressMap::dial("w1.example.lan", 9821);
        EXPECT_EQ(h, "w1.example.lan") << bad;
        EXPECT_EQ(p, 9821) << bad;
    }
}
