//
// VeReMiVNDN - Selective Forwarding (gray hole) on the relay path
//

#include "SelectiveForwarding.h"

namespace veremivndn {

Define_Module(SelectiveForwarding);

void SelectiveForwarding::initialize(int stage)
{
    AttackBase::initialize(stage);
    if (stage == 0) {
        dropProbability = getParameterDouble("dropProbability", 0.6);
        targetPrefix    = getParameter("targetPrefix", "/safety");
        rushDeferMax    = getParameterDouble("rushDeferMax", 0.002);
        packetDroppedSignal  = registerSignal("packetDropped");
        grayHoleActiveSignal = registerSignal("grayHoleActive");
    }
}

void SelectiveForwarding::startAttack()
{
    logAttackEvent("START", "gray hole on relayed Data, prefix " + targetPrefix);
    emit(grayHoleActiveSignal, 1L);
    stats.attacksLaunched++;
}

void SelectiveForwarding::stopAttack()
{
    emit(grayHoleActiveSignal, 0L);
}

bool SelectiveForwarding::dropRelayedData(DataPacket *data)
{
    Enter_Method_Silent();
    if (!data) return false;
    ++relayedSeen;
    if (!attackActive) return false;
    const std::string name = data->getName();
    if (name.rfind(targetPrefix, 0) != 0) return false;
    ++relayedTargeted;
    if (uniform(0.0, 1.0) >= dropProbability) return false;
    ++relayedDropped;
    stats.packetsDropped++;
    emit(packetDroppedSignal, 1L);
    return true;
}

void SelectiveForwarding::finish()
{
    AttackBase::finish();
    recordScalar("grayHoleRelayedSeen", relayedSeen);
    recordScalar("grayHoleRelayedTargeted", relayedTargeted);
    recordScalar("grayHoleRelayedDropped", relayedDropped);
}

} // namespace veremivndn
