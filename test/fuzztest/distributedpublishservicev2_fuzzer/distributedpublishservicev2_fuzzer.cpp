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

#define private public
#define protected public
#include "distributed_device_service.h"
#include "distributed_publish_service.h"
#undef private
#undef protected

#include <algorithm>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "ans_permission_def.h"
#include "batch_remove_box.h"
#include "fuzz_common_base.h"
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
    want.SetParam("seed_str", ConsumeString(fdp, 24));
    want.SetParam("seed_int", fdp.ConsumeIntegral<int32_t>());
    if (withAppName) {
        want.SetParam("notification_collaboration_app_name", ConsumeString(fdp, 32));
    }
    std::string userKey = "notification_collaboration_userId_" +
        Notification::DistributedDeviceService::DeviceTypeToTypeString(deviceType);
    want.SetParam(userKey, fdp.ConsumeIntegral<int32_t>());
    return std::make_shared<AAFwk::WantParams>(want.GetParams());
}

std::shared_ptr<Notification::NotificationUserInput> BuildUserInput(FuzzedDataProvider &fdp)
{
    std::vector<std::string> options;
    for (size_t i = 0; i < fdp.ConsumeIntegralInRange<size_t>(0, 3); ++i) {
        options.emplace_back(ConsumeString(fdp, 20));
    }
    std::set<std::string> mimeTypes;
    if (fdp.ConsumeBool()) {
        mimeTypes.emplace("text/plain");
    }
    return Notification::NotificationUserInput::Create(
        ConsumeNonEmptyString(fdp, 16),
        ConsumeString(fdp, 16), options, true, mimeTypes, BuildWantParams(fdp, false,
        DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE),
        Notification::NotificationConstant::InputEditType::EDIT_AUTO);
}

std::shared_ptr<Notification::NotificationActionButton> BuildActionButton(FuzzedDataProvider &fdp, bool withInput)
{
    auto icon = fdp.ConsumeBool() ? BuildPixelMap(fdp) : nullptr;
    auto userInput = withInput ? BuildUserInput(fdp) : nullptr;
    return Notification::NotificationActionButton::Create(icon,
        ConsumeNonEmptyString(fdp, 24),
        nullptr, BuildWantParams(fdp, false, DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE),
        Notification::NotificationConstant::SemanticActionButton::NONE_ACTION_BUTTON, fdp.ConsumeBool(), {},
        userInput, false);
}

std::shared_ptr<Notification::NotificationContent> BuildContent(
    FuzzedDataProvider &fdp, Notification::NotificationContent::Type type)
{
    switch (type) {
        case Notification::NotificationContent::Type::PICTURE: {
            auto content = std::make_shared<Notification::NotificationPictureContent>();
            content->SetTitle(ConsumeString(fdp, 20));
            content->SetText(ConsumeString(fdp, 24));
            content->SetAdditionalText(ConsumeString(fdp, 24));
            content->SetExpandedTitle(ConsumeString(fdp, 20));
            content->SetBriefText(ConsumeString(fdp, 20));
            content->SetBigPicture(BuildPixelMap(fdp));
            return std::make_shared<Notification::NotificationContent>(content);
        }
        case Notification::NotificationContent::Type::MULTILINE: {
            auto content = std::make_shared<Notification::NotificationMultiLineContent>();
            content->SetTitle(ConsumeString(fdp, 20));
            content->SetText(ConsumeString(fdp, 24));
            content->SetAdditionalText(ConsumeString(fdp, 24));
            content->SetExpandedTitle(ConsumeString(fdp, 20));
            content->SetBriefText(ConsumeString(fdp, 20));
            for (size_t i = 0; i < fdp.ConsumeIntegralInRange<size_t>(0, MAX_LINES); ++i) {
                content->AddSingleLine(ConsumeString(fdp, 24));
            }
            return std::make_shared<Notification::NotificationContent>(content);
        }
        case Notification::NotificationContent::Type::LONG_TEXT: {
            auto content = std::make_shared<Notification::NotificationLongTextContent>();
            content->SetTitle(ConsumeString(fdp, 20));
            content->SetText(ConsumeString(fdp, 24));
            content->SetAdditionalText(ConsumeString(fdp, 24));
            content->SetExpandedTitle(ConsumeString(fdp, 20));
            content->SetBriefText(ConsumeString(fdp, 20));
            content->SetLongText(ConsumeString(fdp, 48));
            return std::make_shared<Notification::NotificationContent>(content);
        }
        case Notification::NotificationContent::Type::LIVE_VIEW:
        case Notification::NotificationContent::Type::LOCAL_LIVE_VIEW: {
            auto content = std::make_shared<Notification::NotificationLiveViewContent>();
            content->SetTitle(ConsumeString(fdp, 20));
            content->SetText(ConsumeString(fdp, 24));
            content->SetAdditionalText(ConsumeString(fdp, 24));
            return std::make_shared<Notification::NotificationContent>(content);
        }
        case Notification::NotificationContent::Type::BASIC_TEXT:
        default: {
            auto content = std::make_shared<Notification::NotificationNormalContent>();
            content->SetTitle(ConsumeString(fdp, 20));
            content->SetText(ConsumeString(fdp, 24));
            content->SetAdditionalText(ConsumeString(fdp, 24));
            return std::make_shared<Notification::NotificationContent>(content);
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
    request->SetAppMessageId(ConsumeString(fdp, 24));
    request->SetOwnerUid(fdp.ConsumeIntegral<int32_t>());
    request->SetCreatorUid(fdp.ConsumeIntegral<int32_t>());
    request->SetOwnerUserId(fdp.ConsumeIntegral<int32_t>());
    request->SetCreatorUserId(fdp.ConsumeIntegral<int32_t>());
    request->SetReceiverUserId(fdp.ConsumeIntegral<int32_t>());
    request->SetOwnerBundleName(ConsumeNonEmptyString(fdp, 24));
    request->SetCreatorBundleName(ConsumeNonEmptyString(fdp, 24));
    request->SetAutoDeletedTime(fdp.ConsumeIntegral<int64_t>());
    request->SetFinishDeadLine(fdp.ConsumeIntegral<int64_t>());
    request->SetCollaboratedReminderFlag(fdp.ConsumeIntegral<uint32_t>());
    request->SetDistributedHashCode(ConsumeString(fdp, 24));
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

void InitToken(FuzzedDataProvider &fdp)
{
    std::vector<std::string> permissions = {
        Notification::OHOS_PERMISSION_NOTIFICATION_CONTROLLER,
        Notification::OHOS_PERMISSION_NOTIFICATION_AGENT_CONTROLLER,
        Notification::OHOS_PERMISSION_SUBSCRIBE_NOTIFICATION,
    };
    MockRandomToken(&fdp, permissions);
}

void PrepareDevices(FuzzedDataProvider &fdp)
{
    auto &deviceService = Notification::DistributedDeviceService::GetInstance();
    deviceService.InitLocalDevice("local_device", ConsumeDeviceType(fdp));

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

    {
        auto removeBox = std::make_shared<Notification::NotificationRemoveBox>();
        removeBox->SetNotificationHashCode("");
        removeBox->SetNotificationSlotType(fdp.ConsumeIntegral<int32_t>());
        removeBox->SetLocalDeviceId(ConsumeString(fdp, 20));
        service.RemoveNotification(removeBox->box_);
    }

    {
        auto removeBox = std::make_shared<Notification::NotificationRemoveBox>();
        removeBox->SetNotificationHashCode(ConsumeString(fdp, 24));
        removeBox->SetNotificationSlotType(static_cast<int32_t>(ConsumeSlotType(fdp)));
        removeBox->SetLocalDeviceId("peer_pad");
        service.RemoveNotification(removeBox->box_);
    }

    {
        auto batchBox = std::make_shared<Notification::BatchRemoveNotificationBox>();
        batchBox->SetNotificationHashCodes("");
        batchBox->SetNotificationSlotTypes("");
        batchBox->SetLocalDeviceId(ConsumeString(fdp, 20));
        service.RemoveNotifications(batchBox->box_);
    }

    {
        auto batchBox = std::make_shared<Notification::BatchRemoveNotificationBox>();
        std::string hashCodes;
        std::string slotTypes;
        size_t count = fdp.ConsumeIntegralInRange<size_t>(1, MAX_HASH_COUNT);
        for (size_t i = 0; i < count; ++i) {
            hashCodes += ConsumeString(fdp, 16) + " ";
            slotTypes += std::to_string(static_cast<int32_t>(ConsumeSlotType(fdp))) + " ";
        }
        batchBox->SetNotificationHashCodes(hashCodes);
        batchBox->SetNotificationSlotTypes(slotTypes);
        batchBox->SetLocalDeviceId("peer_watch");
        service.RemoveNotifications(batchBox->box_);
    }

    std::string hashCode = ConsumeString(fdp, 20);
    int32_t slotType = static_cast<int32_t>(ConsumeSlotType(fdp));
    service.MakeRemvoeBox(hashCode, slotType);

    std::vector<std::string> hashCodes;
    for (size_t i = 0; i < fdp.ConsumeIntegralInRange<size_t>(1, MAX_HASH_COUNT); ++i) {
        hashCodes.emplace_back(ConsumeString(fdp, 16));
    }
    std::string slotTypes = std::to_string(static_cast<int32_t>(ConsumeSlotType(fdp))) + " " +
        std::to_string(static_cast<int32_t>(ConsumeSlotType(fdp)));
    service.MakeBatchRemvoeBox(hashCodes, slotTypes);
    service.BatchRemoveReport(slotTypes, "peer_pad", 0);
    service.BatchRemoveReport(slotTypes, "peer_watch", -1);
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
            Notification::NotificationConstant::SlotType::OTHER, false, true);
        auto requestBox = std::make_shared<Notification::NotificationRequestBox>();
        service.SetNotificationExtendInfo(
            request, DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE, false, requestBox);
    }

    {
        auto request = BuildRequest(fdp, Notification::NotificationContent::Type::BASIC_TEXT,
            Notification::NotificationConstant::SlotType::OTHER, true, true);
        request->SetExtendInfo(BuildWantParams(fdp, false, DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE));
        auto requestBox = std::make_shared<Notification::NotificationRequestBox>();
        service.SetNotificationExtendInfo(
            request, DistributedHardware::DmDeviceType::DEVICE_TYPE_PAD, false, requestBox);
    }

    {
        auto request = BuildRequest(fdp, Notification::NotificationContent::Type::BASIC_TEXT,
            Notification::NotificationConstant::SlotType::OTHER, true, true);
        request->SetExtendInfo(BuildWantParams(fdp, true, DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE));
        auto requestBox = std::make_shared<Notification::NotificationRequestBox>();
        service.SetNotificationExtendInfo(
            request, DistributedHardware::DmDeviceType::DEVICE_TYPE_2IN1, true, requestBox);
    }
}

void FuzzIndirectPublishPath(FuzzedDataProvider &fdp)
{
    auto &service = Notification::DistributedPublishService::GetInstance();

    auto request = BuildRequest(fdp, Notification::NotificationContent::Type::BASIC_TEXT,
        Notification::NotificationConstant::SlotType::SOCIAL_COMMUNICATION, true, true);
    AddButtons(fdp, request, true);
    auto notification = std::make_shared<Notification::Notification>(request);

    Notification::DistributedDeviceInfo phonePeer(
        DistributedHardware::DmDeviceType::DEVICE_TYPE_WATCH, "peer_watch", "network_watch");
    phonePeer.peerState_ = Notification::DeviceState::STATE_ONLINE;
    phonePeer.udid_ = "peer_watch_udid";
    service.SendNotifictionRequest(notification, phonePeer, fdp.ConsumeBool());
    service.OnRemoveNotification(phonePeer, ConsumeString(fdp, 16), static_cast<int32_t>(ConsumeSlotType(fdp)));
    service.OnRemoveNotifications(phonePeer, ConsumeString(fdp, 20) + " " + ConsumeString(fdp, 16),
        std::to_string(static_cast<int32_t>(ConsumeSlotType(fdp))));
}
#else
std::shared_ptr<Notification::TlvBox> BuildDecodeBox(FuzzedDataProvider &fdp, bool liveView)
{
    auto box = std::make_shared<Notification::TlvBox>();
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_HASHCODE, ConsumeString(fdp, 20)));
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
        Notification::BUNDLE_NAME, ConsumeString(fdp, 24)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::BUNDLE_UID, fdp.ConsumeIntegral<int32_t>()));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_APP_MESSAGE_ID, ConsumeString(fdp, 24)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_TITLE, ConsumeString(fdp, 20)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_CONTENT, ConsumeString(fdp, 24)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_ADDITIONAL_TEXT, ConsumeString(fdp, 24)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_BRIEF_TEXT, ConsumeString(fdp, 20)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_EXPANDED_TITLE, ConsumeString(fdp, 20)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_LONG_TITLE, ConsumeString(fdp, 40)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::ACTION_BUTTONS_LENGTH, 2));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::ACTION_BUTTONS_TITILE_INDEX, ConsumeString(fdp, 12)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::ACTION_BUTTONS_TITILE_INDEX + 1, ConsumeString(fdp, 12)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::ACTION_BUTTON_NAME, ConsumeString(fdp, 12)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::ACTION_USER_INPUT, std::string("reply_key")));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::AUTO_DELETE_TIME, fdp.ConsumeIntegral<int64_t>()));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::FINISH_DEADLINE_TIME, fdp.ConsumeIntegral<int64_t>()));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_RECEIVE_USERID, fdp.ConsumeIntegral<int32_t>()));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::LOCAL_DEVICE_USERID, fdp.ConsumeIntegral<int32_t>()));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::LOCAL_DEVICE_ID, std::string("peer_watch")));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_EXTENDINFO, ConsumeString(fdp, 32)));
    box->PutValue(std::make_shared<Notification::TlvItem>(
        Notification::NOTIFICATION_BASIC_INFO, ConsumeString(fdp, 48)));
    if (liveView) {
        std::vector<uint8_t> buffer = fdp.ConsumeBytes<uint8_t>(fdp.ConsumeIntegralInRange<size_t>(0, 64));
        if (!buffer.empty()) {
            box->PutValue(std::make_shared<Notification::TlvItem>(
                Notification::NOTIFICATION_COMMON_LIVEVIEW, buffer.data(), buffer.size()));
        }
    } else {
        box->PutValue(std::make_shared<Notification::TlvItem>(Notification::ALL_LINES_LENGTH, 2));
        box->PutValue(std::make_shared<Notification::TlvItem>(
            Notification::NOTIFICATION_ALL_LINES_START_INDEX, ConsumeString(fdp, 16)));
        box->PutValue(std::make_shared<Notification::TlvItem>(
            Notification::NOTIFICATION_ALL_LINES_START_INDEX + 1, ConsumeString(fdp, 16)));
    }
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
    FuzzedDataProvider fdp(data, size);
    InitToken(fdp);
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
