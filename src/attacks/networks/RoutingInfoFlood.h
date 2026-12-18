//
// VeReMiVNDN v1.1 - Routing Information Flood
//
// The attacker broadcasts forged prefix announcements at a high rate, each
// carrying several fabricated prefixes with a long route lifetime. Every
// neighbour that hears them installs the routes; once its bounded route
// table is full, it evicts the entries closest to expiry, which are the
// short-lived, frequently refreshed honest routes. The neighbour then has no
// next hop to designate and falls back to broadcast, and the flood also
// consumes channel airtime.
//
// In v1.0.0 the flooding functions only incremented counters, and the only
// visible effect came from renaming the attacker's own Interests (independent
// evaluation, Reddy and Karri, Nov 2026). Here the forged traffic is on the
// air and acts on the neighbours' tables.
//
#ifndef __VEREMIVNDN_ROUTINGINFOFLOOD_H
#define __VEREMIVNDN_ROUTINGINFOFLOOD_H

#include "../AttackBase.h"
#include <string>

namespace veremivndn {

class VehicleController;

class RoutingInfoFlood : public AttackBase
{
  private:
    double announceRate = 60.0;        // forged announcements per second
    int prefixesPerAnnouncement = 6;
    double routeLifetime = 30.0;
    int ttl = 1;
    int namespaceSize = 5000;          // pool the fabricated prefixes are drawn from
    cMessage *floodTimer = nullptr;
    int seq = 0;
    long announcements = 0, fabricatedRoutes = 0;
    VehicleController *ctl();

  protected:
    virtual void initialize(int stage) override;
    virtual void handleMessage(cMessage *msg) override;
    virtual void finish() override;
    virtual void startAttack() override;
    virtual void stopAttack() override;
    virtual void executeAttack() override {}
    virtual cMessage *manipulatePacket(cMessage *msg) override { return msg; }

  public:
    virtual ~RoutingInfoFlood();
};

} // namespace veremivndn

#endif
