/*
 * Copyright (c) 2021 Huawei Device Co., Ltd.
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

#include "distributedpublishservicev2_fuzzer.h"

#include <fuzzer/FuzzedDataProvider.h>

// NOLINTBEGIN(readability-identifier-naming,cppcoreguidelines-macro-usage)
#define private public
#define protected public
#include "distributed_device_service.h"
#include "distributed_publish_service.h"
#undef private
#undef protected
// NOLINTEND(readability-identifier-naming,cppcoreguidelines-macro-usage)

#include <algorithm>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "batch_remove_box.h"
#include "mock_pixel_map.h"
#include "notification.h"
#include "notification_action_button.h"
#include "notification_basic_content.h"
#include "notification_content.h"
#include "notification_live_view_content.h"
#include "notification_long_text_content.h"
#include "notification_multiline_content.h"
#include "notification_normal_content.h"
#include "notification_picture_content.h"
#include "notification_request.h"
#include "notification_user_input.h"
#include "remove_box.h"
#include "request_box.h"
#include "tlv_box.h"
#include "want.h"
#include "want_params.h"

namespace OHOS {
namespace {
constexpr size_t MAX_STRING_LENGTH = 64;
constexpr size_t MAX_LINES = 4;
constexpr size_t MAX_HASH_COUNT = 4;
constexpr size_t MAX_BUTTON_COUNT = 5;
constexpr size_t MAX_USER_INPUT_OPTIONS = 3;
constexpr size_t SHORT_TEXT_LENGTH = 12;
constexpr size_t DEVICE_TEXT_LENGTH = 16;
constexpr size_t TITLE_LENGTH = 20;
constexpr size_t CONTENT_TEXT_LENGTH = 24;
constexpr size_t APP_NAME_LENGTH = 32;
constexpr size_t LONG_TITLE_LENGTH = 40;
constexpr size_t LONG_TEXT_LENGTH = 48;
constexpr size_t LIVE_VIEW_BUFFER_LENGTH = 64;
constexpr size_t ACTION_BUTTON_COUNT = 2;
constexpr size_t NEXT_ACTION_BUTTON_OFFSET = 1;
constexpr char REPLY_KEY[] = "reply_key";
constexpr char LOCAL_DEVICE_ID_SEED[] = "local_device";
constexpr char PEER_WATCH_DEVICE_ID[] = "peer_watch";

std::string ConsumeString(FuzzedDataProvider &fdp, size_t maxLength = MAX_STRING_LENGTH)
{
    return fdp.ConsumeRandomLengthString(maxLength);
}

std::string ConsumeNonEmptyString(FuzzedDataProvider &fdp, size_t maxLength = MAX_STRING_LENGTH)
{
    std::string value = ConsumeString(fdp, maxLength);
    if (value.empty()) {
        value = "seed";
    }
    return value;
}

uint16_t ConsumeDeviceType(FuzzedDataProvider &fdp)
{
    static const std::vector<uint16_t> deviceTypes = {
        DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE,
        DistributedHardware::DmDeviceType::DEVICE_TYPE_WATCH,
        DistributedHardware::DmDeviceType::DEVICE_TYPE_PAD,
        DistributedHardware::DmDeviceType::DEVICE_TYPE_PC,
        DistributedHardware::DmDeviceType::DEVICE_TYPE_2IN1,
    };
    return deviceTypes[fdp.ConsumeIntegralInRange<size_t>(0, deviceTypes.size() - 1)];
}

Notification::NotificationConstant::SlotType ConsumeSlotType(FuzzedDataProvider &fdp)
{
    return static_cast<Notification::NotificationConstant::SlotType>(
        fdp.ConsumeIntegralInRange<int32_t>(
            static_cast<int32_t>(Notification::NotificationConstant::SlotType::OTHER),
            static_cast<int32_t>(Notification::NotificationConstant::SlotType::LIVE_VIEW)));
}

std::shared_ptr<Media::PixelMap> BuildPixelMap(FuzzedDataProvider &fdp)
{
    return Notification::ObjectBuilder<Media::PixelMap>::BuildSharedPtr(&fdp);
}

std::shared_ptr<AAFwk::WantParams> BuildWantParams(FuzzedDataProvider &fdp, bool withAppName, int32_t deviceType)
{
    AAFwk::Want want;
    want.SetParam("seed_str", ConsumeString(fdp, CONTENT_TEXT_LENGTH));
    want.SetParam("seed_int", fdp.ConsumeIntegral<int32_t>());
    if (withAppName) {
        want.SetParam("notification_collaboration_app_name", ConsumeString(fdp, APP_NAME_LENGTH));
    }
    std::string userKey = "notification_collaboration_userId_" +
        Notification::DistributedDeviceService::DeviceTypeToTypeString(deviceType);
    want.SetParam(userKey, fdp.ConsumeIntegral<int32_t>());
    return std::make_shared<AAFwk::WantParams>(want.GetParams());
}

std::shared_ptr<Notification::NotificationUserInput> BuildUserInput(FuzzedDataProvider &fdp)
{
    std::vector<std::string> options;
    for (size_t i = 0; i < fdp.ConsumeIntegralInRange<size_t>(0, MAX_USER_INPUT_OPTIONS); ++i) {
        options.emplace_back(ConsumeString(fdp, TITLE_LENGTH));
    }
    std::set<std::string> mimeTypes;
    if (fdp.ConsumeBool()) {
        mimeTypes.emplace("text/plain");
    }
    return Notification::NotificationUserInput::Create(
        ConsumeNonEmptyString(fdp, DEVICE_TEXT_LENGTH),
        ConsumeString(fdp, DEVICE_TEXT_LENGTH), options, true, mimeTypes, BuildWantParams(fdp, false,
        DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE),
        Notification::NotificationConstant::InputEditType::EDIT_AUTO);
}

std::shared_ptr<Notification::NotificationActionButton> BuildActionButton(FuzzedDataProvider &fdp, bool withInput)
{
    auto icon = fdp.ConsumeBool() ? BuildPixelMap(fdp) : nullptr;
    auto userInput = withInput ? BuildUserInput(fdp) : nullptr;
    return Notification::NotificationActionButton::Create(icon,
        ConsumeNonEmptyString(fdp, CONTENT_TEXT_LENGTH),
        nullptr, BuildWantParams(fdp, false, DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE),
        Notification::NotificationConstant::SemanticActionButton::NONE_ACTION_BUTTON, fdp.ConsumeBool(), {},
        userInput, false);
}

std::shared_ptr<Notification::NotificationContent> BuildPictureContent(FuzzedDataProvider &fdp)
{
    auto content = std::make_shared<Notification::NotificationPictureContent>();
    content->SetTitle(ConsumeString(fdp, TITLE_LENGTH));
    content->SetText(ConsumeString(fdp, CONTENT_TEXT_LENGTH));
    content->SetAdditionalText(ConsumeString(fdp, CONTENT_TEXT_LENGTH));
    content->SetExpandedTitle(ConsumeString(fdp, TITLE_LENGTH));
    content->SetBriefText(ConsumeString(fdp, TITLE_LENGTH));
    content->SetBigPicture(BuildPixelMap(fdp));
    return std::make_shared<Notification::NotificationContent>(content);
}

std::shared_ptr<Notification::NotificationContent> BuildMultiLineContent(FuzzedDataProvider &fdp)
{
    auto content = std::make_shared<Notification::NotificationMultiLineContent>();
    content->SetTitle(ConsumeString(fdp, TITLE_LENGTH));
    content->SetText(ConsumeString(fdp, CONTENT_TEXT_LENGTH));
    content->SetAdditionalText(ConsumeString(fdp, CONTENT_TEXT_LENGTH));
    content->SetExpandedTitle(ConsumeString(fdp, TITLE_LENGTH));
    content->SetBriefText(ConsumeString(fdp, TITLE_LENGTH));
    for (size_t i = 0; i < fdp.ConsumeIntegralInRange<size_t>(0, MAX_LINES); ++i) {
        content->AddSingleLine(ConsumeString(fdp, CONTENT_TEXT_LENGTH));
    }
    return std::make_shared<Notification::NotificationContent>(content);
}

std::shared_ptr<Notification::NotificationContent> BuildLongTextContent(FuzzedDataProvider &fdp)
{
    auto content = std::make_shared<Notification::NotificationLongTextContent>();
    content->SetTitle(ConsumeString(fdp, TITLE_LENGTH));
    content->SetText(ConsumeString(fdp, CONTENT_TEXT_LENGTH));
    content->SetAdditionalText(ConsumeString(fdp, CONTENT_TEXT_LENGTH));
    content->SetExpandedTitle(ConsumeString(fdp, TITLE_LENGTH));
    content->SetBriefText(ConsumeString(fdp, TITLE_LENGTH));
    content->SetLongText(ConsumeString(fdp, LONG_TEXT_LENGTH));
    return std::make_shared<Notification::NotificationContent>(content);
}

std::shared_ptr<Notification::NotificationContent> BuildLiveViewContent(FuzzedDataProvider &fdp)
{
    auto content = std::make_shared<Notification::NotificationLiveViewContent>();
    content->SetTitle(ConsumeString(fdp, TITLE_LENGTH));
    content->SetText(ConsumeString(fdp, CONTENT_TEXT_LENGTH));
    content->SetAdditionalText(ConsumeString(fdp, CONTENT_TEXT_LENGTH));
    return std::make_shared<Notification::NotificationContent>(content);
}

std::shared_ptr<Notification::NotificationContent> BuildNormalContent(FuzzedDataProvider &fdp)
{
    auto content = std::make_shared<Notification::NotificationNormalContent>();
    content->SetTitle(ConsumeString(fdp, TITLE_LENGTH));
    content->SetText(ConsumeString(fdp, CONTENT_TEXT_LENGTH));
    content->SetAdditionalText(ConsumeString(fdp, CONTENT_TEXT_LENGTH));
    return std::make_shared<Notification::NotificationContent>(content);
}

std::shared_ptr<Notification::NotificationContent> BuildContent(
    FuzzedDataProvider &fdp, Notification::NotificationContent::Type type)
{
    switch (type) {
        case Notification::NotificationContent::Type::PICTURE: {
            return BuildPictureContent(fdp);
        }
        case Notification::NotificationContent::Type::MULTILINE: {
            return BuildMultiLineContent(fdp);
        }
        case Notification::NotificationContent::Type::LONG_TEXT: {
            return BuildLongTextContent(fdp);
        }
        case Notification::NotificationContent::Type::LIVE_VIEW:
        case Notification::NotificationContent::Type::LOCAL_LIVE_VIEW: {
            return BuildLiveViewContent(fdp);
        }
        case Notification::NotificationContent::Type::BASIC_TEXT:
        default: {
            return BuildNormalContent(fdp);
        }
    }
}

sptr<Notification::NotificationRequest> BuildRequest(FuzzedDataProvider &fdp,
    Notification::NotificationContent::Type contentType, Notification::NotificationConstant::SlotType slotType,
    bool withExtendInfo, bool withIcons)
{
    sptr<Notification::NotificationRequest> request =
        new Notification::NotificationRequest(fdp.ConsumeIntegral<int32_t>());
    request->SetSlotType(slotType);
    request->SetContent(BuildContent(fdp, contentType));
    request->SetAppMessageId(ConsumeString(fdp, CONTENT_TEXT_LENGTH));
    request->SetOwnerUid(fdp.ConsumeIntegral<int32_t>());
    request->SetCreatorUid(fdp.ConsumeIntegral<int32_t>());
    request->SetOwnerUserId(fdp.ConsumeIntegral<int32_t>());
    request->SetCreatorUserId(fdp.ConsumeIntegral<int32_t>());
    request->SetReceiverUserId(fdp.ConsumeIntegral<int32_t>());
    request->SetOwnerBundleName(ConsumeNonEmptyString(fdp, CONTENT_TEXT_LENGTH));
    request->SetCreatorBundleName(ConsumeNonEmptyString(fdp, CONTENT_TEXT_LENGTH));
    request->SetAutoDeletedTime(fdp.ConsumeIntegral<int64_t>());
    request->SetFinishDeadLine(fdp.ConsumeIntegral<int64_t>());
    request->SetCollaboratedReminderFlag(fdp.ConsumeIntegral<uint32_t>());
    request->SetDistributedHashCode(ConsumeString(fdp, CONTENT_TEXT_LENGTH));
    request->SetDistributedCollaborate(fdp.ConsumeBool());
    if (withIcons) {
        request->SetLittleIcon(BuildPixelMap(fdp));
        request->SetBigIcon(BuildPixelMap(fdp));
        request->SetOverlayIcon(BuildPixelMap(fdp));
    }
    if (withExtendInfo) {
        request->SetExtendInfo(BuildWantParams(fdp, fdp.ConsumeBool(),
            DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE));
    }
    return request;
}

void AddButtons(FuzzedDataProvider &fdp, const sptr<Notification::NotificationRequest> &request, bool withReplyButton)
{
    size_t count = fdp.ConsumeIntegralInRange<size_t>(1, MAX_BUTTON_COUNT);
    for (size_t i = 0; i < count; ++i) {
        bool addReply = withReplyButton && (i == 0 || fdp.ConsumeBool());
        auto button = BuildActionButton(fdp, addReply);
        if (button != nullptr) {
            request->AddActionButton(button);
        }
    }
}

void PrepareDevices(FuzzedDataProvider &fdp)
{
    auto &deviceService = Notification::DistributedDeviceService::GetInstance();
    deviceService.GetDeviceList().clear();
    deviceService.InitLocalDevice(LOCAL_DEVICE_ID_SEED, ConsumeDeviceType(fdp));

    Notification::DistributedDeviceInfo peerPad(
        DistributedHardware::DmDeviceType::DEVICE_TYPE_PAD, "peer_pad", "network_pad");
    peerPad.peerState_ = Notification::DeviceState::STATE_ONLINE;
    peerPad.udid_ = "peer_pad_udid";
    peerPad.abilityId_ = fdp.ConsumeIntegral<int32_t>();
    deviceService.AddDeviceInfo(peerPad);

    Notification::DistributedDeviceInfo peerWatch(
        DistributedHardware::DmDeviceType::DEVICE_TYPE_WATCH, "peer_watch", "network_watch");
    peerWatch.peerState_ = Notification::DeviceState::STATE_ONLINE;
    peerWatch.udid_ = "peer_watch_udid";
    peerWatch.abilityId_ = fdp.ConsumeIntegral<int32_t>();
    deviceService.AddDeviceInfo(peerWatch);
}

#ifdef DISTRIBUTED_FEATURE_MASTER
void FuzzRemoveInterfaces(FuzzedDataProvider &fdp)
{
    auto &service = Notification::DistributedPublishService::GetInstance();
    std::string emptyHashCode;
    int32_t emptySlotType = fdp.ConsumeIntegral<int32_t>();
    (void)service.MakeRemvoeBox(emptyHashCode, emptySlotType);

    std::string hashCode = ConsumeString(fdp, TITLE_LENGTH);
    int32_t slotType = static_cast<int32_t>(ConsumeSlotType(fdp));
    (void)service.MakeRemvoeBox(hashCode, slotType);

    std::vector<std::string> hashCodes;
    for (size_t i = 0; i < fdp.ConsumeIntegralInRange<size_t>(1, MAX_HASH_COUNT); ++i) {
        hashCodes.emplace_back(ConsumeString(fdp, DEVICE_TEXT_LENGTH));
    }
    std::string slotTypes = std::to_string(static_cast<int32_t>(ConsumeSlotType(fdp))) + " " +
        std::to_string(static_cast<int32_t>(ConsumeSlotType(fdp)));
    (void)service.MakeBatchRemvoeBox(hashCodes, slotTypes);
}

void FuzzSetNotificationContent(FuzzedDataProvider &fdp)
{
    auto &service = Notification::DistributedPublishService::GetInstance();
    auto requestBox = std::make_shared<Notification::NotificationRequestBox>();

    std::shared_ptr<Notification::NotificationContent> nullContent;
    service.SetNotificationContent(nullContent, Notification::NotificationContent::Type::BASIC_TEXT, requestBox);

    service.SetNotificationContent(
        BuildContent(fdp, Notification::NotificationContent::Type::PICTURE),
        Notification::NotificationContent::Type::PICTURE, requestBox);
    service.SetNotificationContent(
        BuildContent(fdp, Notification::NotificationContent::Type::MULTILINE),
        Notification::NotificationContent::Type::MULTILINE, requestBox);
    service.SetNotificationContent(
        BuildContent(fdp, Notification::NotificationContent::Type::LONG_TEXT),
        Notification::NotificationContent::Type::LONG_TEXT, requestBox);
    service.SetNotificationContent(
        BuildContent(fdp, Notification::NotificationContent::Type::BASIC_TEXT),
        Notification::NotificationContent::Type::BASIC_TEXT, requestBox);
    service.SetNotificationContent(
        BuildContent(fdp, Notification::NotificationContent::Type::LIVE_VIEW),
        Notification::NotificationContent::Type::LIVE_VIEW, requestBox);
}

void FuzzSetNotificationButtons(FuzzedDataProvider &fdp)
{
    auto &service = Notification::DistributedPublishService::GetInstance();

    {
        sptr<Notification::NotificationRequest> emptyRequest = new Notification::NotificationRequest();
        auto requestBox = std::make_shared<Notification::NotificationRequestBox>();
        service.SetNotificationButtons(emptyRequest, DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE,
            Notification::NotificationConstant::SlotType::OTHER, requestBox);
    }

    {
        auto request = BuildRequest(fdp, Notification::NotificationContent::Type::BASIC_TEXT,
            Notification::NotificationConstant::SlotType::SOCIAL_COMMUNICATION, false, false);
        AddButtons(fdp, request, true);
        auto requestBox = std::make_shared<Notification::NotificationRequestBox>();
        service.SetNotificationButtons(request, DistributedHardware::DmDeviceType::DEVICE_TYPE_PAD,
            Notification::NotificationConstant::SlotType::SOCIAL_COMMUNICATION, requestBox);
    }

    {
        auto request = BuildRequest(fdp, Notification::NotificationContent::Type::BASIC_TEXT,
            Notification::NotificationConstant::SlotType::SOCIAL_COMMUNICATION, false, false);
        AddButtons(fdp, request, true);
        auto requestBox = std::make_shared<Notification::NotificationRequestBox>();
        service.SetNotificationButtons(request, DistributedHardware::DmDeviceType::DEVICE_TYPE_WATCH,
            Notification::NotificationConstant::SlotType::SOCIAL_COMMUNICATION, requestBox);
    }
}

void FuzzSetNotificationExtendInfo(FuzzedDataProvider &fdp)
{
    auto &service = Notification::DistributedPublishService::GetInstance();

    {
        auto request = BuildRequest(fdp, Notification::NotificationContent::Type::BASIC_TEXT,
            Notification::NotificationConstant::SlotType::OTHER, false, true);
        auto requestBox = std::make_shared<Notification::NotificationRequestBox>();
        service.SetNotificationExtendInfo(
            request, DistributedHardware::DmDeviceType::DEVICE_TYPE_WATCH, false, requestBox);
    }

    {
        auto request = BuildRequest(fdp, Notification::NotificationContent::Type::BASIC_TEXT,
            Notification::NotificationConstant::SlotType::OTHER, true, true);
        auto requestBox = std::make_shared<Notification::NotificationRequestBox>();
        service.SetNotificationExtendInfo(
            request, DistributedHardware::DmDeviceType::DEVICE_TYPE_WATCH, true, requestBox);
    }
}

void FuzzIndirectPublishPath(FuzzedDataProvider &fdp)
{
    auto &service = Notification::DistributedPublishService::GetInstance();
    auto request = BuildRequest(fdp, Notification::NotificationContent::Type::BASIC_TEXT,
        Notification::NotificationConstant::SlotType::SOCIAL_COMMUNICATION, false, true);
    AddButtons(fdp, request, true);
    auto requestBox = std::make_shared<Notification::NotificationRequestBox>();
    service.SetNotificationContent(request->GetContent(), request->GetNotificationType(), requestBox);
    service.SetNotificationButtons(request, DistributedHardware::DmDeviceType::DEVICE_TYPE_PAD,
        request->GetSlotType(), requestBox);
    service.SetNotificationExtendInfo(request, DistributedHardware::DmDeviceType::DEVICE_TYPE_WATCH, false,
        requestBox);
    requestBox->SetDeviceId(PEER_WATCH_DEVICE_ID);
    requestBox->SetNotificationHashCode(ConsumeString(fdp, TITLE_LENGTH));
    requestBox->SetSlotType(static_cast<int32_t>(request->GetSlotType()));
    requestBox->SetContentType(static_cast<int32_t>(request->GetNotificationType()));
    requestBox->SetAppMessageId(request->GetAppMessageId());
    requestBox->SetCreatorBundleUid(request->GetOwnerUid());
    requestBox->SetCreatorBundleName(request->GetOwnerBundleName());
    requestBox->SetReminderFlag(static_cast<int32_t>(request->GetCollaboratedReminderFlag()));
    (void)requestBox->Serialize();
}
#else
void PutDecodeBoxBaseFields(FuzzedDataProvider &fdp, const std::shared_ptr<Notification::TlvBox> &box, bool liveView)
{
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_HASHCODE, ConsumeString(fdp, TITLE_LENGTH)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_SLOT_TYPE,
        static_cast<int32_t>(liveView ? Notification::NotificationConstant::SlotType::LIVE_VIEW :
        Notification::NotificationConstant::SlotType::SOCIAL_COMMUNICATION)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_CONTENT_TYPE,
        static_cast<int32_t>(liveView ? Notification::NotificationContent::Type::LIVE_VIEW :
        Notification::NotificationContent::Type::LONG_TEXT)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_REMINDERFLAG, fdp.ConsumeIntegral<int32_t>()));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::BUNDLE_NAME, ConsumeString(fdp, CONTENT_TEXT_LENGTH)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::BUNDLE_UID, fdp.ConsumeIntegral<int32_t>()));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_APP_MESSAGE_ID, ConsumeString(fdp, CONTENT_TEXT_LENGTH)));
}

void PutDecodeBoxContentFields(FuzzedDataProvider &fdp, const std::shared_ptr<Notification::TlvBox> &box)
{
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_TITLE, ConsumeString(fdp, TITLE_LENGTH)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_CONTENT, ConsumeString(fdp, CONTENT_TEXT_LENGTH)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_ADDITIONAL_TEXT, ConsumeString(fdp, CONTENT_TEXT_LENGTH)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_BRIEF_TEXT, ConsumeString(fdp, TITLE_LENGTH)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_EXPANDED_TITLE, ConsumeString(fdp, TITLE_LENGTH)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_LONG_TITLE, ConsumeString(fdp, LONG_TITLE_LENGTH)));
}

void PutDecodeBoxActionFields(FuzzedDataProvider &fdp, const std::shared_ptr<Notification::TlvBox> &box)
{
    box->PutValue(std::make_shared<Notification::TlvItem>(Notification::ACTION_BUTTONS_LENGTH, ACTION_BUTTON_COUNT));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::ACTION_BUTTONS_TITILE_INDEX, ConsumeString(fdp, SHORT_TEXT_LENGTH)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::ACTION_BUTTONS_TITILE_INDEX + NEXT_ACTION_BUTTON_OFFSET,
        ConsumeString(fdp, SHORT_TEXT_LENGTH)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::ACTION_BUTTON_NAME, ConsumeString(fdp, SHORT_TEXT_LENGTH)));
    box->PutValue(std::make_shared<Notification::TlvItem>(Notification::ACTION_USER_INPUT, std::string(REPLY_KEY)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::AUTO_DELETE_TIME, fdp.ConsumeIntegral<int64_t>()));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::FINISH_DEADLINE_TIME, fdp.ConsumeIntegral<int64_t>()));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_RECEIVE_USERID, fdp.ConsumeIntegral<int32_t>()));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::LOCAL_DEVICE_USERID, fdp.ConsumeIntegral<int32_t>()));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::LOCAL_DEVICE_ID, std::string(PEER_WATCH_DEVICE_ID)));
}

void PutDecodeBoxExtendedFields(FuzzedDataProvider &fdp, const std::shared_ptr<Notification::TlvBox> &box)
{
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_EXTENDINFO, ConsumeString(fdp, APP_NAME_LENGTH)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_BASIC_INFO, ConsumeString(fdp, LONG_TEXT_LENGTH)));
}

void PutDecodeBoxVariableFields(
    FuzzedDataProvider &fdp, const std::shared_ptr<Notification::TlvBox> &box, bool liveView)
{
    if (liveView) {
        std::vector<uint8_t> buffer =
            fdp.ConsumeBytes<uint8_t>(fdp.ConsumeIntegralInRange<size_t>(0, LIVE_VIEW_BUFFER_LENGTH));
        if (!buffer.empty()) {
            box->PutValue(std::make_shared<Notification::TlvItem>(
                Notification::NOTIFICATION_COMMON_LIVEVIEW, buffer.data(), buffer.size()));
        }
        return;
    }

    box->PutValue(std::make_shared<Notification::TlvItem>(Notification::ALL_LINES_LENGTH, ACTION_BUTTON_COUNT));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_ALL_LINES_START_INDEX, ConsumeString(fdp, DEVICE_TEXT_LENGTH)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_ALL_LINES_START_INDEX + NEXT_ACTION_BUTTON_OFFSET,
        ConsumeString(fdp, DEVICE_TEXT_LENGTH)));
}

std::shared_ptr<Notification::TlvBox> BuildDecodeBox(FuzzedDataProvider &fdp, bool liveView)
{
    auto box = std::make_shared<Notification::TlvBox>();
    PutDecodeBoxBaseFields(fdp, box, liveView);
    PutDecodeBoxContentFields(fdp, box);
    PutDecodeBoxActionFields(fdp, box);
    PutDecodeBoxExtendedFields(fdp, box);
    PutDecodeBoxVariableFields(fdp, box, liveView);
    return box;
}

void FuzzDecodePath(FuzzedDataProvider &fdp)
{
    auto &service = Notification::DistributedPublishService::GetInstance();

    Notification::NotificationRequestBox basicBox(BuildDecodeBox(fdp, false));
    sptr<Notification::NotificationRequest> request = new Notification::NotificationRequest();
    service.MakeNotificationReminderFlag(basicBox, request);
    service.MakeNotificationContent(basicBox, request, false,
        static_cast<int32_t>(Notification::NotificationContent::Type::LONG_TEXT));
    service.MakeNotificationBasicContent(basicBox, request,
        static_cast<int32_t>(Notification::NotificationContent::Type::BASIC_TEXT));
    service.MakeNotificationBasicContent(basicBox, request,
        static_cast<int32_t>(Notification::NotificationContent::Type::MULTILINE));
    service.MakeNotificationBasicContent(basicBox, request,
        static_cast<int32_t>(Notification::NotificationContent::Type::PICTURE));
    service.MakeNotificationBasicContent(basicBox, request,
        static_cast<int32_t>(Notification::NotificationContent::Type::CONVERSATION));

    Notification::NotificationRequestBox liveViewBox(BuildDecodeBox(fdp, true));
    service.MakeNotificationContent(liveViewBox, request, true,
        static_cast<int32_t>(Notification::NotificationContent::Type::LIVE_VIEW));
}
#endif
}  // namespace

bool DoSomethingInterestingWithMyAPI(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0) {
        return false;
    }

    FuzzedDataProvider fdp(data, size);
    PrepareDevices(fdp);

#ifdef DISTRIBUTED_FEATURE_MASTER
    FuzzRemoveInterfaces(fdp);
    FuzzSetNotificationContent(fdp);
    FuzzSetNotificationButtons(fdp);
    FuzzSetNotificationExtendInfo(fdp);
    FuzzIndirectPublishPath(fdp);
#else
    FuzzDecodePath(fdp);
#endif
    return true;
}
}  // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::DoSomethingInterestingWithMyAPI(data, size);
    return 0;
}
