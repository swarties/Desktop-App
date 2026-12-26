#pragma once

#include <QSharedPointer>
#include <QVector>
#include "api_responses/portmap.h"
#include "engine/connectionmanager/connectors/ikev2/ikev2sessionparams.h"
#include "engine/connectionmanager/connectors/openvpn/openvpnsessionparams.h"
#include "engine/connectionmanager/connectors/wireguard/wireguardsessionparams.h"
#include "engine/locationsmodel/baselocationinfo.h"
#include "types/connectionsettings.h"
#include "types/multihop.h"
#include "types/proxysettings.h"

struct ChainHopRequest
{
    OpenVpnSessionParams openVpn;
    WireGuardSessionParams wireGuard;
    Ikev2SessionParams ikev2;
    QSharedPointer<locationsmodel::BaseLocationInfo> bli;
    types::ConnectionSettings connectionSettings;
    api_responses::PortMap portMap;
    types::ProxySettings proxySettings;
    IpStack ipStackEgress = IpStack::kAuto;
    QString preferredNodeHostname;
    types::ChainRole role = types::ChainRole::Single;
};

struct ConnectRequest
{
    // Per-protocol session data; the factory hands each connector its own struct at construction.
    // amneziawgPreset appears in both openVpn and wireGuard deliberately (both protocols consume it).
    // proxySettings also stays top-level because ConnectionManager reads it for the LAN-proxy warning.
    OpenVpnSessionParams openVpn;
    WireGuardSessionParams wireGuard;
    Ikev2SessionParams ikev2;

    QSharedPointer<locationsmodel::BaseLocationInfo> bli;
    types::ConnectionSettings connectionSettings;
    api_responses::PortMap portMap;
    types::ProxySettings proxySettings;
    IpStack ipStackEgress = IpStack::kAuto;
    bool bEmitAuthError = false;
    QString preferredNodeHostname;

    // Optional core chain selection (empty = existing single-location behavior).
    types::ChainSpec chain;
    // Per-hop resolved inputs for a multi-hop chain. Each entry gets its own strategy and connector.
    QVector<ChainHopRequest> hopRequests;
};
