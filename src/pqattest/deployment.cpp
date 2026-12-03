// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqattest/deployment.h>

#include <chain.h>
#include <consensus/params.h>
#include <validation.h>
#include <versionbits.h>

namespace pqattest {
namespace {
int AddDelay(int activation, int delay)
{
    if (delay == Consensus::PQCLParams::NEVER) return Stages::NEVER;
    return delay > Stages::NEVER - activation ? Stages::NEVER : activation + delay;
}
} // namespace

Stages GetStages(const CBlockIndex* pindexPrev, const Consensus::Params& params, VersionBitsCache& cache)
{
    Stages stages;
    if (params.pqcl.activationHeight != Consensus::PQCLParams::NEVER) {
        stages.activation = params.pqcl.activationHeight;
    } else {
        if (cache.State(pindexPrev, params, Consensus::DEPLOYMENT_PQCL) != ThresholdState::ACTIVE) return stages;
        stages.activation = cache.StateSinceHeight(pindexPrev, params, Consensus::DEPLOYMENT_PQCL);
    }
    stages.enforcement = AddDelay(stages.activation, params.pqcl.enforceDelay);
    stages.freeze = AddDelay(stages.activation, params.pqcl.freezeDelay);
    return stages;
}

Stages GetStages(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    return GetStages(pindexPrev, chainman.GetConsensus(), chainman.VersionBitsCacheFor(pindexPrev));
}

} // namespace pqattest
