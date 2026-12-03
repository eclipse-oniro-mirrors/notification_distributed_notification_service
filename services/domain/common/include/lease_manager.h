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

#ifndef ANS_DOMAIN_COMMON_LEASE_MANAGER_H
#define ANS_DOMAIN_COMMON_LEASE_MANAGER_H

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "deadline_table.h"

namespace OHOS::Notification::Domain {
/**
 * @brief One resource a lease is taken on, as the manager sees it (ARCH-DEC-021/039).
 *
 * The manager owns counting and waiting; the resource owns the protocol; callbacks run on the queue.
 */
class ILeaseResource {
public:
    virtual ~ILeaseResource() = default;

    /**
     * @brief Takes the resource.
     * @param done held=false when it could not be taken: the lease is degraded, nothing to give back.
     */
    virtual void Acquire(std::function<void(bool held)> done) = 0;

    /** @brief Gives the resource back. @param done released=false when it could not be confirmed. */
    virtual void Release(std::function<void(bool released)> done) = 0;

    /**
     * @brief A held lease got a new holder; e.g. re-lock to re-arm a timeout. The default keeps it.
     */
    virtual void OnRefAdded(std::function<void(bool held)> done)
    {
        done(true);
    }
};

struct LeaseRef;
struct Lease;
/** Opaque reference to one acquisition. Copyable; Release() on it is idempotent. */
using LeaseHandle = std::shared_ptr<LeaseRef>;

/**
 * @brief Reference counting with idle expiry over ILeaseResource (ARCH-DEC-021, OPEN-015).
 *
 * A lease for a key is shared by everyone who asks: the first acquires it, later ones add a reference;
 * when the last goes the resource is kept for the idle time, then released.
 *
 * Threading: all methods on the owner queue, waiters included.
 */
class LeaseManager : public std::enable_shared_from_this<LeaseManager> {
public:
    /** Called only when a new lease has to be created for a key. */
    using MakeResource = std::function<std::shared_ptr<ILeaseResource>()>;
    /** Invoked once per Acquire, on the owner queue, with the handle the caller must Release and
     *  held=true when the lease is held. */
    using Waiter = std::function<void(const LeaseHandle& handle, bool held)>;

    explicit LeaseManager(std::shared_ptr<DeadlineTable> deadlines);

    /**
     * @brief Takes a reference on the lease for key; the reference counts from this call.
     *
     * @param idleTtlMs How long the resource is kept after the last reference goes.
     * @param waiter Invoked once, on the owner queue, with held=true when the lease is held.
     */
    LeaseHandle Acquire(const std::string& key, MakeResource makeResource, int64_t idleTtlMs, Waiter waiter);

    /** @brief Drops a reference; the last one starts the idle timer. A void or default handle is fine. */
    void Release(const LeaseHandle& handle);

    /**
     * @brief Drops a reference; when it was the last one the resource is given back immediately.
     */
    void ReleaseNow(const LeaseHandle& handle);

    /** @brief Whether the lease for key is held right now (not acquiring, not releasing). */
    bool IsHeld(const std::string& key) const;

    /** @brief Whether this specific reference still counts on a held, non-releasing lease. */
    bool IsHeldBy(const LeaseHandle& handle) const;

    /**
     * @brief Gives the resource back now; every outstanding reference becomes void, so a newer lease is
     *        never decremented.
     */
    void ForceRelease(const std::string& key);

    /** @brief Drops all bookkeeping; resources are given back by their owners at shutdown. */
    void Shutdown();

    size_t Size() const
    {
        return leases_.size();
    }

private:
    void Attach(const std::string& key, const LeaseHandle& ref);
    void ReleaseInternal(const LeaseHandle& handle, bool immediate);
    void Resolve(const LeaseHandle& ref, bool held);
    void ResolveWaiters(const std::shared_ptr<Lease>& lease, bool held);
    void OnAcquired(const std::shared_ptr<Lease>& lease, bool held);
    void OnRefAddedResult(const std::shared_ptr<Lease>& lease, bool stillHeld);
    void OnReleased(const std::shared_ptr<Lease>& lease, bool released);
    void ScheduleIdle(const std::shared_ptr<Lease>& lease);
    void OnLeaseIdle(const std::shared_ptr<Lease>& lease);
    void StartRelease(const std::shared_ptr<Lease>& lease);
    void Erase(const std::shared_ptr<Lease>& lease);
    std::shared_ptr<Lease> Find(const std::string& key) const;

    std::shared_ptr<DeadlineTable> deadlines_;
    std::map<std::string, std::shared_ptr<Lease>> leases_;
};
} // namespace OHOS::Notification::Domain
#endif  // ANS_DOMAIN_COMMON_LEASE_MANAGER_H
