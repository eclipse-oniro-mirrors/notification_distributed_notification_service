/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "lease_manager.h"

#include <algorithm>
#include <cinttypes>
#include <utility>

#include "ans_log_wrapper.h"

namespace OHOS::Notification::Domain {
/** One reference handed out by LeaseManager::Acquire; it follows its lease through re-acquisitions. */
struct LeaseRef {
    LeaseManager::MakeResource makeResource;
    LeaseManager::Waiter waiter;
    std::shared_ptr<Lease> lease;
    int64_t idleTtlMs {30000};  // Fallback only: Acquire() always supplies the policy value.
    bool counted {false};
    bool active {true};
};

/** The shared lease of one key. Detached from the manager when released; kept alive by its refs. */
struct Lease {
    std::string key;
    std::shared_ptr<ILeaseResource> resource;
    int32_t refCount {0};
    bool acquiring {false};
    bool held {false};
    bool releasing {false};
    /** ForceRelease arrived while acquiring: give it straight back once the acquire lands. */
    bool releaseWhenAcquired {false};
    int64_t idleDeadlineId {DeadlineTable::INVALID_ID};
    int64_t idleTtlMs {30000};
    std::vector<LeaseHandle> refs;
    std::vector<LeaseHandle> waiters;
};
} // namespace OHOS::Notification::Domain

namespace OHOS::Notification::Domain {
LeaseManager::LeaseManager(std::shared_ptr<DeadlineTable> deadlines) : deadlines_(std::move(deadlines))
{
}

LeaseHandle LeaseManager::Acquire(const std::string& key, MakeResource makeResource, int64_t idleTtlMs, Waiter waiter)
{
    auto ref = std::make_shared<LeaseRef>();
    ref->makeResource = std::move(makeResource);
    ref->waiter = std::move(waiter);
    ref->idleTtlMs = idleTtlMs;
    Attach(key, ref);
    return ref;
}

void LeaseManager::Attach(const std::string& key, const LeaseHandle& ref)
{
    std::shared_ptr<Lease> lease = Find(key);
    if (!lease) {
        lease = std::make_shared<Lease>();
        lease->key = key;
        lease->resource = ref->makeResource();
        leases_[key] = lease;
    }
    lease->idleTtlMs = ref->idleTtlMs;
    ref->lease = lease;
    ref->counted = true;
    lease->refCount++;
    lease->refs.push_back(ref);
    deadlines_->Clear(lease->idleDeadlineId);
    if (lease->acquiring || lease->releasing) {
        lease->waiters.push_back(ref);
        return;
    }
    std::weak_ptr<LeaseManager> weak = shared_from_this();
    if (lease->held) {
        // Already held: the new holder does not wait for the resource's reaction to being shared.
        lease->resource->OnRefAdded([weak, lease](bool stillHeld) {
            if (auto self = weak.lock()) {
                self->OnRefAddedResult(lease, stillHeld);
            }
        });
        Resolve(ref, true);
        return;
    }
    lease->acquiring = true;
    lease->waiters.push_back(ref);
    lease->resource->Acquire([weak, lease](bool held) {
        if (auto self = weak.lock()) {
            self->OnAcquired(lease, held);
        }
    });
}

void LeaseManager::Resolve(const LeaseHandle& ref, bool held)
{
    if (!ref->active || !ref->waiter) {
        return;
    }
    ref->waiter(ref, held);
}

void LeaseManager::Release(const LeaseHandle& handle)
{
    ReleaseInternal(handle, false);
}

void LeaseManager::ReleaseNow(const LeaseHandle& handle)
{
    ReleaseInternal(handle, true);
}

void LeaseManager::ReleaseInternal(const LeaseHandle& handle, bool immediate)
{
    if (!handle || !handle->active) {
        return;
    }
    handle->active = false;
    if (!handle->counted) {
        return;
    }
    handle->counted = false;
    std::shared_ptr<Lease> lease = handle->lease;
    if (!lease) {
        return;
    }
    lease->refCount = std::max(0, lease->refCount - 1);
    auto eraseFrom = [](std::vector<LeaseHandle>& v, const LeaseHandle& h) {
        v.erase(std::remove(v.begin(), v.end(), h), v.end());
    };
    eraseFrom(lease->refs, handle);
    if (lease->refCount > 0) {
        return;
    }
    if (lease->held) {
        if (immediate) {
            StartRelease(lease);
        } else {
            ScheduleIdle(lease);
        }
    } else if (!lease->acquiring && !lease->releasing) {
        Erase(lease);
    }
}

bool LeaseManager::IsHeld(const std::string& key) const
{
    std::shared_ptr<Lease> lease = Find(key);
    return lease && lease->held && !lease->releasing;
}

bool LeaseManager::IsHeldBy(const LeaseHandle& handle) const
{
    if (!handle || !handle->active || !handle->counted || !handle->lease) {
        return false;
    }
    const std::shared_ptr<Lease>& lease = handle->lease;
    return lease->held && !lease->releasing;
}

void LeaseManager::ForceRelease(const std::string& key)
{
    std::shared_ptr<Lease> lease = Find(key);
    if (!lease) {
        return;
    }
    // Holders are voided: a lease created later for the same key must never be decremented by them.
    // Askers still waiting keep their place and are acquired afresh after the give-back below.
    std::vector<LeaseHandle> waiting;
    for (const LeaseHandle& ref : lease->refs) {
        bool isWaiter = std::find(lease->waiters.begin(), lease->waiters.end(), ref) != lease->waiters.end();
        if (isWaiter) {
            waiting.push_back(ref);
        } else {
            ref->active = false;
            ref->counted = false;
        }
    }
    lease->refs = waiting;
    lease->refCount = static_cast<int32_t>(waiting.size());
    if (lease->acquiring) {
        // Resolved through OnAcquired, which gives the resource straight back (ARCH-DEC-040).
        lease->releaseWhenAcquired = true;
        return;
    }
    if (lease->releasing) {
        return;
    }
    StartRelease(lease);
}

void LeaseManager::Shutdown()
{
    leases_.clear();
}

void LeaseManager::OnAcquired(const std::shared_ptr<Lease>& lease, bool held)
{
    lease->acquiring = false;
    lease->held = held;
    if (lease->releaseWhenAcquired) {
        // Forced back while being taken: give it straight back, waiters are then acquired afresh.
        lease->releaseWhenAcquired = false;
        if (lease->held) {
            StartRelease(lease);
            return;
        }
        ResolveWaiters(lease, false);
        Erase(lease);
        return;
    }
    ResolveWaiters(lease, held);
    if (!lease->held) {
        // Degraded: there is nothing to give back later; the refs stay valid only for symmetry.
        Erase(lease);
        return;
    }
    if (lease->refCount == 0) {
        // Obtained, but every holder let go meanwhile: start the idle countdown right away.
        ScheduleIdle(lease);
    }
}

void LeaseManager::ResolveWaiters(const std::shared_ptr<Lease>& lease, bool held)
{
    std::vector<LeaseHandle> waiters = lease->waiters;
    lease->waiters.clear();
    for (const LeaseHandle& ref : waiters) {
        Resolve(ref, held);
    }
}

void LeaseManager::OnRefAddedResult(const std::shared_ptr<Lease>& lease, bool stillHeld)
{
    lease->held = stillHeld;
    if (stillHeld) {
        return;
    }
    // Lost while shared (e.g. the lock could not be re-armed): nothing to unlock later.
    deadlines_->Clear(lease->idleDeadlineId);
    if (lease->refCount == 0) {
        Erase(lease);
    }
}

void LeaseManager::ScheduleIdle(const std::shared_ptr<Lease>& lease)
{
    if (lease->refCount != 0 || lease->idleDeadlineId != DeadlineTable::INVALID_ID || !lease->held ||
        lease->releasing) {
        return;
    }
    bool alarmArmed = true;
    int64_t ttl = std::max<int64_t>(0, lease->idleTtlMs);
    std::weak_ptr<LeaseManager> weak = shared_from_this();
    lease->idleDeadlineId = deadlines_->Schedule(ttl, [weak, lease]() {
        if (auto self = weak.lock()) {
            self->OnLeaseIdle(lease);
        }
    }, alarmArmed);
    if (lease->idleDeadlineId == DeadlineTable::INVALID_ID) {
        // The expiry cannot be timed: give the resource back now rather than never.
        StartRelease(lease);
    }
}

void LeaseManager::OnLeaseIdle(const std::shared_ptr<Lease>& lease)
{
    lease->idleDeadlineId = DeadlineTable::INVALID_ID;
    if (lease->refCount != 0) {
        return;
    }
    ANS_LOGI("lease %{public}s idle, releasing", lease->key.c_str());
    StartRelease(lease);
}

void LeaseManager::StartRelease(const std::shared_ptr<Lease>& lease)
{
    deadlines_->Clear(lease->idleDeadlineId);
    if (!lease->held) {
        if (!lease->acquiring && !lease->releasing && lease->waiters.empty()) {
            Erase(lease);
        }
        return;
    }
    lease->held = false;
    lease->releasing = true;
    std::weak_ptr<LeaseManager> weak = shared_from_this();
    lease->resource->Release([weak, lease](bool released) {
        if (auto self = weak.lock()) {
            self->OnReleased(lease, released);
        }
    });
}

void LeaseManager::OnReleased(const std::shared_ptr<Lease>& lease, bool released)
{
    if (!released) {
        ANS_LOGW("lease %{public}s give-back was not confirmed", lease->key.c_str());
    }
    // Detach first: the waiters below may create a fresh lease for the same key.
    Erase(lease);
    std::vector<LeaseHandle> waiters = lease->waiters;
    lease->waiters.clear();
    for (const LeaseHandle& ref : waiters) {
        if (ref->active) {
            Attach(lease->key, ref);
        }
    }
}

void LeaseManager::Erase(const std::shared_ptr<Lease>& lease)
{
    deadlines_->Clear(lease->idleDeadlineId);
    auto it = leases_.find(lease->key);
    if (it != leases_.end() && it->second == lease) {
        leases_.erase(it);
    }
}

std::shared_ptr<Lease> LeaseManager::Find(const std::string& key) const
{
    auto it = leases_.find(key);
    return it == leases_.end() ? nullptr : it->second;
}
} // namespace OHOS::Notification::Domain
