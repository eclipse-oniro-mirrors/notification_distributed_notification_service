/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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

#ifndef BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_INTERFACES_INNER_API_NOTIFICATION_LIVE_VIEW_CONTENT_H
#define BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_INTERFACES_INNER_API_NOTIFICATION_LIVE_VIEW_CONTENT_H

#include <cstddef>

#include "notification_action_button.h"
#include "notification_basic_content.h"
#include "parcel.h"
#include "pixel_map.h"
#include "want_params.h"
#include "want_agent.h"

namespace OHOS {
namespace Notification {
using PictureMap = std::map<std::string, std::vector<std::shared_ptr<Media::PixelMap>>>;
using PictureMarshallingMap = std::map<std::string, std::vector<std::string>>;
class NotificationLiveViewContent : public NotificationBasicContent {
public:
    static const uint32_t MAX_VERSION;
    /**
     * @brief Maximum number of reply buttons a live view may carry. The limit is enforced on the
     * write side (AddReplyButton/SetReplyButtons) so that the marshalled count never exceeds it.
     */
    static const uint32_t MAX_REPLY_BUTTONS;
    enum class LiveViewStatus {
        LIVE_VIEW_CREATE,
        LIVE_VIEW_INCREMENTAL_UPDATE,
        LIVE_VIEW_END,
        LIVE_VIEW_FULL_UPDATE,
        LIVE_VIEW_PENDING_CREATE = 4,
        LIVE_VIEW_PENDING_END = 6,
        LIVE_VIEW_BUTT = 255
    };

    enum class LiveViewRemoveStatus: uint32_t {
        LIVE_VIEW_INVAILD,
        LIVE_VIEW_REMOVE,
        LIVE_VIEW_NO_REMOVE
    };

    NotificationLiveViewContent() = default;
    ~NotificationLiveViewContent() override = default;
    /**
     * @brief Set the status of the liveView notification.
     *
     * @param status Indicates the status of liveView notification.
     */
    void SetLiveViewStatus(const LiveViewStatus status);

    /**
     * @brief Obtains the status of the liveView notification.
     *
     * @return Returns the status that attached to this notification.
     */
    LiveViewStatus GetLiveViewStatus() const;

    /**
     * @brief Set the version of the liveView notification.
     *
     * @param status Indicates the version of liveView notification.
     */
    void SetVersion(uint32_t version);

    /**
     * @brief Obtains the version of the liveView notification.
     *
     * @return Returns the version that attached to this notification.
     */
    uint32_t GetVersion() const;

    /**
     * @brief Sets extra parameters that are stored as key-value pairs for the notification content.
     *
     * @param extras Indicates the WantParams object containing the extra parameters in key-value pair format.
     */
    void SetExtraInfo(const std::shared_ptr<AAFwk::WantParams> &extras);

    /**
     * @brief Obtains the WantParams object set in the notification content.
     *
     * @return Returns the WantParams object.
     */
    std::shared_ptr<AAFwk::WantParams> GetExtraInfo() const;

    /**
     * @brief Sets extra picture parameters that are stored as key-value pairs for the notification content.
     *
     * @param picture Indicates the picture object containing the extra picture parameters in key-value pair format.
     */
    void SetPicture(const PictureMap &pictureMap);

    /**
     * @brief Obtains the picture object map in the notification content.
     *
     * @return Returns the picture map object.
     */
    PictureMap GetPicture() const;

    /**
     * @brief Returns a string representation of the object.
     *
     * @return Returns a string representation of the object.
     */
    std::string Dump() override;

    /**
     * @brief Converts a NotificationLiveViewContent object into a Json.
     *
     * @param jsonObject Indicates the Json object.
     * @return Returns true if succeed; returns false otherwise.
     */
    bool ToJson(nlohmann::json &jsonObject) const override;

    /**
     * @brief Creates a NotificationLiveViewContent object from a Json.
     *
     * @param jsonObject Indicates the Json object.
     * @return Returns the NotificationLiveViewContent object.
     */
    static NotificationLiveViewContent *FromJson(const nlohmann::json &jsonObject);

    /**
     * @brief Creates a picture object from a Json.
     *
     * @param jsonObject Indicates the Json object.
     */
    void ConvertPictureFromJson(const nlohmann::json &jsonObject);

    /**
     * @brief Marshal a object into a Parcel.
     * @param parcel the object into the parcel.
     * @return Returns true if succeed; returns false otherwise.
     */
    bool Marshalling(Parcel &parcel) const override;

    /**
     * @brief Unmarshal object from a Parcel.
     *
     * @param parcel Indicates the parcel object.
     * @return Returns the NotificationLiveViewContent object.
     */
    static NotificationLiveViewContent *Unmarshalling(Parcel &parcel);

    bool MarshallingPictureMap(Parcel &parcel) const;

    void ClearPictureMap();

    void SetIsOnlyLocalUpdate(const bool &isOnlyLocalUpdate);

    bool GetIsOnlyLocalUpdate() const;

    /**
     * @brief Set isRemoveOnProcessExit property.
     *
     * @param removeOnProcessExitState Is remove on process exit.
     */
    void SetRemoveOnProcessExitState(const LiveViewRemoveStatus &removeOnProcessExitState);

    /**
     * @brief Get isRemoveOnProcessExit property.
     *
     * @return Is remove on process exit.
     */
    LiveViewRemoveStatus GetRemoveOnProcessExitState() const;

    void SetCreatePid(int32_t pid);

    int32_t GetCreatePid() const;

    void SetExtensionWantAgent(const std::shared_ptr<AbilityRuntime::WantAgent::WantAgent> &wantAgent);

    const std::shared_ptr<AbilityRuntime::WantAgent::WantAgent> GetExtensionWantAgent() const;

    void SetUid(const int32_t uid);

    int32_t GetUid() const;

    bool MarshallingExtensionWantAgent(Parcel &parcel) const;

    bool MarshallingCreatePid(Parcel &parcel) const;

    /**
     * @brief Replace the reply buttons carried by this live view.
     *
     * At most MAX_REPLY_BUTTONS buttons are kept; extra ones are silently dropped (OPEN-035).
     * Calling this method marks the reply buttons as explicitly carried, even when the vector is
     * empty: an incremental update with an explicit empty list clears the stored buttons.
     *
     * @param replyButtons Indicates the reply buttons. Null entries are skipped.
     */
    void SetReplyButtons(const std::vector<std::shared_ptr<NotificationActionButton>> &replyButtons);

    /**
     * @brief Append one reply button.
     *
     * @param replyButton Indicates the reply button to append.
     * @return Returns true if appended; false if the button is null or the limit is reached.
     */
    bool AddReplyButton(const std::shared_ptr<NotificationActionButton> &replyButton);

    /**
     * @brief Obtains the reply buttons carried by this live view.
     *
     * @return Returns the reply buttons, empty when the live view does not support reply.
     */
    std::vector<std::shared_ptr<NotificationActionButton>> GetReplyButtons() const;

    /**
     * @brief Obtains the number of reply buttons carried by this live view.
     *
     * @return Returns the count, 0 when the live view does not support reply.
     */
    size_t GetReplyButtonCount() const;

    /**
     * @brief Whether reply buttons were explicitly carried by this live view.
     *
     * A false value means the content did not mention replyButtons at all; a true value with an
     * empty GetReplyButtons() means the sender explicitly cleared them (an empty array).
     *
     * @return Returns true when reply buttons were explicitly carried.
     */
    bool HasReplyButtons() const;

    /**
     * @brief Copies reply buttons together with their explicit-carry state from another content.
     *
     * @param other Indicates the live view content to copy from.
     */
    void CopyReplyButtonsFrom(const NotificationLiveViewContent &other);

    bool MarshallingReplyButtons(Parcel &parcel) const;

protected:
    /**
     * @brief Read a NotificationLiveViewContent object from a Parcel.
     *
     * @param parcel Indicates the parcel object.
     * @return Returns true if succeed; returns false otherwise.
     */
    bool ReadFromParcel(Parcel &parcel) override;

private:
    bool PictureToJson(nlohmann::json &jsonObject) const;
    bool ReadPictureMapFromParcel(Parcel &parcel);
    bool ReadTrailingFieldsFromParcel(Parcel &parcel);
    bool ReadReplyButtonsFromParcel(Parcel &parcel);
    bool ReplyButtonsToJson(nlohmann::json &jsonObject) const;
    void ReadReplyButtonsFromJson(const nlohmann::json &jsonObject);
    LiveViewStatus liveViewStatus_ {};
    uint32_t version_ {MAX_VERSION};
    std::shared_ptr<AAFwk::WantParams> extraInfo_ {};
    PictureMap pictureMap_ {};
    bool isOnlyLocalUpdate_ = false;
    int32_t uid_ = -1;
    std::shared_ptr<AbilityRuntime::WantAgent::WantAgent> extensionWantAgent_ {};
    LiveViewRemoveStatus removeOnProcessExitState_ = LiveViewRemoveStatus::LIVE_VIEW_INVAILD;
    int32_t createPid_ = -1;
    std::vector<std::shared_ptr<NotificationActionButton>> replyButtons_ {};
    bool hasReplyButtons_ = false;
};
}  // namespace Notification
}  // namespace OHOS

#endif  // BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_INTERFACES_INNER_API_NOTIFICATION_LIVE_VIEW_CONTENT_H
