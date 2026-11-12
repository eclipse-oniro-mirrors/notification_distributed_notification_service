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

#include "distributedpublishservicev2_fuzzer.h"

#include <fuzzer/FuzzedDataProvider.h>

#include "distributed_device_service.h"
#include "distributed_publish_service.h"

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
#include "notification_conversational_content.h"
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
constexpr char DISTRIBUTED_LABEL[] = "ans_distributed";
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
    size_t optionCount = fdp.ConsumeIntegralInRange<size_t>(0, MAX_USER_INPUT_OPTIONS);
    for (size_t i = 0; i < optionCount; ++i) {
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
    size_t lineCount = fdp.ConsumeIntegralInRange<size_t>(0, MAX_LINES);
    for (size_t i = 0; i < lineCount; ++i) {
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
    sptr<Notification::NotificationRequest> request(
        new Notification::NotificationRequest(fdp.ConsumeIntegral<int32_t>()));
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

std::shared_ptr<Notification::NotificationRemoveBox> BuildForwardRemoveBox(
    const std::string &hashCode, int32_t slotType)
{
    auto removeBox = std::make_shared<Notification::NotificationRemoveBox>();
    removeBox->SetNotificationHashCode(std::string(DISTRIBUTED_LABEL) + hashCode);
    removeBox->SetNotificationSlotType(slotType);
    (void)removeBox->Serialize();
    return removeBox;
}

std::shared_ptr<Notification::BatchRemoveNotificationBox> BuildForwardBatchRemoveBox(
    const std::vector<std::string> &hashCodes, const std::string &slotTypes)
{
    auto batchRemoveBox = std::make_shared<Notification::BatchRemoveNotificationBox>();
    std::string hashCodeString;
    for (const auto &hashCode : hashCodes) {
        hashCodeString.append(DISTRIBUTED_LABEL).append(hashCode).append(" ");
    }
    batchRemoveBox->SetNotificationHashCodes(hashCodeString);
    batchRemoveBox->SetNotificationSlotTypes(slotTypes);
    (void)batchRemoveBox->Serialize();
    return batchRemoveBox;
}

void FillRequestBoxFromBasicContent(
    const std::shared_ptr<Notification::NotificationBasicContent> &basic,
    const std::shared_ptr<Notification::NotificationRequestBox> &box)
{
    box->SetNotificationTitle(basic->GetTitle());
    box->SetNotificationText(basic->GetText());
    box->SetNotificationAdditionalText(basic->GetAdditionalText());
}

void FillRequestBoxFromPictureContent(
    const std::shared_ptr<Notification::NotificationPictureContent> &picture,
    const std::shared_ptr<Notification::NotificationRequestBox> &box)
{
    FillRequestBoxFromBasicContent(picture, box);
    box->SetNotificationExpandedTitle(picture->GetExpandedTitle());
    box->SetNotificationBriefText(picture->GetBriefText());
    box->SetNotificationBigPicture(picture->GetBigPicture());
}

void FillRequestBoxFromMultiLineContent(
    const std::shared_ptr<Notification::NotificationMultiLineContent> &multiline,
    const std::shared_ptr<Notification::NotificationRequestBox> &box)
{
    FillRequestBoxFromBasicContent(multiline, box);
    box->SetNotificationExpandedTitle(multiline->GetExpandedTitle());
    box->SetNotificationBriefText(multiline->GetBriefText());
    box->SetNotificationAllLines(multiline->GetAllLines());
}

void FillRequestBoxFromLongTextContent(
    const std::shared_ptr<Notification::NotificationLongTextContent> &longText,
    const std::shared_ptr<Notification::NotificationRequestBox> &box)
{
    FillRequestBoxFromBasicContent(longText, box);
    box->SetNotificationExpandedTitle(longText->GetExpandedTitle());
    box->SetNotificationBriefText(longText->GetBriefText());
    box->SetNotificationLongText(longText->GetLongText());
}

void FillRequestBoxFromContent(const std::shared_ptr<Notification::NotificationContent> &content,
    Notification::NotificationContent::Type type, const std::shared_ptr<Notification::NotificationRequestBox> &box)
{
    if (content == nullptr || content->GetNotificationContent() == nullptr || box == nullptr) {
        return;
    }

    switch (type) {
        case Notification::NotificationContent::Type::PICTURE: {
            auto picture =
                std::static_pointer_cast<Notification::NotificationPictureContent>(content->GetNotificationContent());
            FillRequestBoxFromPictureContent(picture, box);
            return;
        }
        case Notification::NotificationContent::Type::MULTILINE: {
            auto multiline = std::static_pointer_cast<Notification::NotificationMultiLineContent>(
                content->GetNotificationContent());
            FillRequestBoxFromMultiLineContent(multiline, box);
            return;
        }
        case Notification::NotificationContent::Type::LONG_TEXT: {
            auto longText =
                std::static_pointer_cast<Notification::NotificationLongTextContent>(content->GetNotificationContent());
            FillRequestBoxFromLongTextContent(longText, box);
            return;
        }
        case Notification::NotificationContent::Type::LIVE_VIEW:
        case Notification::NotificationContent::Type::LOCAL_LIVE_VIEW:
        case Notification::NotificationContent::Type::BASIC_TEXT:
        default: {
            auto basic =
                std::static_pointer_cast<Notification::NotificationBasicContent>(content->GetNotificationContent());
            FillRequestBoxFromBasicContent(basic, box);
            return;
        }
    }
}

bool IsLargeScreenDevice(int32_t deviceType)
{
    return deviceType == DistributedHardware::DmDeviceType::DEVICE_TYPE_2IN1 ||
        deviceType == DistributedHardware::DmDeviceType::DEVICE_TYPE_PAD ||
        deviceType == DistributedHardware::DmDeviceType::DEVICE_TYPE_PC;
}

void FillRequestBoxButtons(const sptr<Notification::NotificationRequest> &request, int32_t deviceType,
    Notification::NotificationConstant::SlotType slotType,
    const std::shared_ptr<Notification::NotificationRequestBox> &box)
{
    if (request == nullptr || box == nullptr) {
        return;
    }

    auto actionButtons = request->GetActionButtons();
    if (actionButtons.empty()) {
        return;
    }

    if (IsLargeScreenDevice(deviceType)) {
        std::vector<std::string> buttonsTitle;
        size_t length = actionButtons.size();
        if (length > Notification::NotificationConstant::MAX_BTN_NUM) {
            length = Notification::NotificationConstant::MAX_BTN_NUM;
        }
        for (size_t i = 0; i < length; ++i) {
            if (actionButtons[i] == nullptr) {
                return;
            }
            if (actionButtons[i]->GetUserInput() != nullptr) {
                continue;
            }
            buttonsTitle.push_back(actionButtons[i]->GetTitle());
        }
        box->SetActionButtonsTitle(buttonsTitle);
        return;
    }

    if (slotType != Notification::NotificationConstant::SlotType::SOCIAL_COMMUNICATION) {
        return;
    }

    for (const auto &button : actionButtons) {
        if (button == nullptr || button->GetUserInput() == nullptr) {
            continue;
        }
        std::string inputKey = button->GetUserInput()->GetInputKey();
        if (inputKey.empty()) {
            continue;
        }
        box->SetNotificationActionName(button->GetTitle());
        box->SetNotificationUserInput(inputKey);
        return;
    }
}

#ifndef DISTRIBUTED_FEATURE_MASTER
void FillRequestFromReminderFields(const Notification::NotificationRequestBox &box,
    const sptr<Notification::NotificationRequest> &request)
{
    if (request == nullptr) {
        return;
    }

    int32_t intValue = 0;
    std::string stringValue;
    if (box.GetSlotType(intValue)) {
        request->SetSlotType(static_cast<Notification::NotificationConstant::SlotType>(intValue));
    }
    if (box.GetReminderFlag(intValue)) {
        request->SetCollaboratedReminderFlag(static_cast<uint32_t>(intValue));
    }
    if (box.GetAppMessageId(stringValue)) {
        request->SetAppMessageId(stringValue);
    }
    if (box.GetCreatorBundleName(stringValue)) {
        request->SetOwnerBundleName(stringValue);
        request->SetCreatorBundleName(stringValue);
    }
    if (box.GetCreatorBundleUid(intValue)) {
        request->SetOwnerUid(intValue);
        request->SetCreatorUid(intValue);
    }
    if (box.GetNotificationHashCode(stringValue)) {
        request->SetDistributedHashCode(stringValue);
    }
    request->SetDistributedCollaborate(true);
}

struct RequestContentFields {
    std::string title;
    std::string text;
    std::string additionalText;
    std::string briefText;
    std::string expandedTitle;
};

RequestContentFields ReadRequestContentFields(const Notification::NotificationRequestBox &box,
    Notification::NotificationContent::Type type)
{
    RequestContentFields fields;
    box.GetNotificationTitle(fields.title);
    box.GetNotificationText(fields.text);
    box.GetNotificationAdditionalText(fields.additionalText);
    if (type == Notification::NotificationContent::Type::LONG_TEXT ||
        type == Notification::NotificationContent::Type::MULTILINE ||
        type == Notification::NotificationContent::Type::PICTURE) {
        box.GetNotificationBriefText(fields.briefText);
        box.GetNotificationExpandedTitle(fields.expandedTitle);
    }
    return fields;
}

void ApplyBasicFields(const RequestContentFields &fields,
    const std::shared_ptr<Notification::NotificationBasicContent> &content)
{
    content->SetTitle(fields.title);
    content->SetText(fields.text);
    content->SetAdditionalText(fields.additionalText);
}

void FillRequestWithNormalContent(const RequestContentFields &fields,
    const sptr<Notification::NotificationRequest> &request)
{
    auto content = std::make_shared<Notification::NotificationNormalContent>();
    ApplyBasicFields(fields, content);
    request->SetContent(std::make_shared<Notification::NotificationContent>(content));
}

void FillRequestWithConversationContent(const RequestContentFields &fields,
    const sptr<Notification::NotificationRequest> &request)
{
    auto content = std::make_shared<Notification::NotificationConversationalContent>();
    ApplyBasicFields(fields, content);
    request->SetContent(std::make_shared<Notification::NotificationContent>(content));
}

void FillRequestWithLongTextContent(const Notification::NotificationRequestBox &box, const RequestContentFields &fields,
    const sptr<Notification::NotificationRequest> &request)
{
    auto content = std::make_shared<Notification::NotificationLongTextContent>();
    std::string longText;
    box.GetNotificationLongText(longText);
    ApplyBasicFields(fields, content);
    content->SetBriefText(fields.briefText);
    content->SetExpandedTitle(fields.expandedTitle);
    content->SetLongText(longText);
    request->SetContent(std::make_shared<Notification::NotificationContent>(content));
}

void FillRequestWithMultiLineContent(const Notification::NotificationRequestBox &box,
    const RequestContentFields &fields, const sptr<Notification::NotificationRequest> &request)
{
    auto content = std::make_shared<Notification::NotificationMultiLineContent>();
    std::vector<std::string> allLines;
    box.GetNotificationAllLines(allLines);
    ApplyBasicFields(fields, content);
    content->SetBriefText(fields.briefText);
    content->SetExpandedTitle(fields.expandedTitle);
    for (const auto &line : allLines) {
        content->AddSingleLine(line);
    }
    request->SetContent(std::make_shared<Notification::NotificationContent>(content));
}

void FillRequestWithPictureContent(const Notification::NotificationRequestBox &box, const RequestContentFields &fields,
    const sptr<Notification::NotificationRequest> &request)
{
    auto content = std::make_shared<Notification::NotificationPictureContent>();
    std::shared_ptr<Media::PixelMap> picture;
    box.GetNotificationBigPicture(picture);
    ApplyBasicFields(fields, content);
    content->SetBriefText(fields.briefText);
    content->SetExpandedTitle(fields.expandedTitle);
    content->SetBigPicture(picture);
    request->SetContent(std::make_shared<Notification::NotificationContent>(content));
}

void FillRequestFromBasicContent(const Notification::NotificationRequestBox &box,
    const sptr<Notification::NotificationRequest> &request, int32_t contentType)
{
    if (request == nullptr) {
        return;
    }

    auto type = static_cast<Notification::NotificationContent::Type>(contentType);
    RequestContentFields fields = ReadRequestContentFields(box, type);

    switch (type) {
        case Notification::NotificationContent::Type::BASIC_TEXT: {
            FillRequestWithNormalContent(fields, request);
            return;
        }
        case Notification::NotificationContent::Type::CONVERSATION: {
            FillRequestWithConversationContent(fields, request);
            return;
        }
        case Notification::NotificationContent::Type::LONG_TEXT: {
            FillRequestWithLongTextContent(box, fields, request);
            return;
        }
        case Notification::NotificationContent::Type::MULTILINE: {
            FillRequestWithMultiLineContent(box, fields, request);
            return;
        }
        case Notification::NotificationContent::Type::PICTURE: {
            FillRequestWithPictureContent(box, fields, request);
            return;
        }
        default: {
            return;
        }
    }
}

void FillRequestFromContent(const Notification::NotificationRequestBox &box,
    const sptr<Notification::NotificationRequest> &request, bool isCommonLiveView, int32_t contentType)
{
    if (request == nullptr) {
        return;
    }

    if (!isCommonLiveView) {
        FillRequestFromBasicContent(box, request, contentType);
        return;
    }

    std::vector<uint8_t> buffer;
    if (!box.GetCommonLiveView(buffer)) {
        return;
    }

    int64_t timeValue = 0;
    std::string stringValue;
    auto content = std::make_shared<Notification::NotificationLiveViewContent>();
    if (box.GetNotificationText(stringValue)) {
        content->SetText(stringValue);
    }
    if (box.GetNotificationTitle(stringValue)) {
        content->SetTitle(stringValue);
    }
    if (box.GetAutoDeleteTime(timeValue)) {
        request->SetAutoDeletedTime(timeValue);
    }
    if (box.GetFinishTime(timeValue)) {
        request->SetFinishDeadLine(timeValue);
    }
    content->SetExtraInfo(std::make_shared<AAFwk::WantParams>());
    request->SetContent(std::make_shared<Notification::NotificationContent>(content));
}
#endif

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
    std::string emptyHashCode;
    int32_t emptySlotType = fdp.ConsumeIntegral<int32_t>();
    auto emptyRemoveBox = BuildForwardRemoveBox(emptyHashCode, emptySlotType);
    Notification::NotificationRemoveBox parsedEmptyBox(emptyRemoveBox->box_);
    std::string parsedHashCode;
    int32_t parsedSlotType = 0;
    (void)parsedEmptyBox.GetNotificationHashCode(parsedHashCode);
    (void)parsedEmptyBox.GetNotificationSlotType(parsedSlotType);

    std::string hashCode = ConsumeString(fdp, TITLE_LENGTH);
    int32_t slotType = static_cast<int32_t>(ConsumeSlotType(fdp));
    auto removeBox = BuildForwardRemoveBox(hashCode, slotType);
    Notification::NotificationRemoveBox parsedRemoveBox(removeBox->box_);
    (void)parsedRemoveBox.GetNotificationHashCode(parsedHashCode);
    (void)parsedRemoveBox.GetNotificationSlotType(parsedSlotType);

    std::vector<std::string> hashCodes;
    size_t hashCodeCount = fdp.ConsumeIntegralInRange<size_t>(1, MAX_HASH_COUNT);
    for (size_t i = 0; i < hashCodeCount; ++i) {
        hashCodes.emplace_back(ConsumeString(fdp, DEVICE_TEXT_LENGTH));
    }
    std::string slotTypes = std::to_string(static_cast<int32_t>(ConsumeSlotType(fdp))) + " " +
        std::to_string(static_cast<int32_t>(ConsumeSlotType(fdp)));
    auto batchRemoveBox = BuildForwardBatchRemoveBox(hashCodes, slotTypes);
    Notification::BatchRemoveNotificationBox parsedBatchRemoveBox(batchRemoveBox->box_);
    std::string parsedHashCodes;
    std::string parsedSlotTypes;
    (void)parsedBatchRemoveBox.GetNotificationHashCodes(parsedHashCodes);
    (void)parsedBatchRemoveBox.GetNotificationSlotTypes(parsedSlotTypes);
}

void FuzzSetNotificationContent(FuzzedDataProvider &fdp)
{
    auto requestBox = std::make_shared<Notification::NotificationRequestBox>();

    std::shared_ptr<Notification::NotificationContent> nullContent;
    FillRequestBoxFromContent(nullContent, Notification::NotificationContent::Type::BASIC_TEXT, requestBox);

    FillRequestBoxFromContent(
        BuildContent(fdp, Notification::NotificationContent::Type::PICTURE),
        Notification::NotificationContent::Type::PICTURE, requestBox);
    FillRequestBoxFromContent(
        BuildContent(fdp, Notification::NotificationContent::Type::MULTILINE),
        Notification::NotificationContent::Type::MULTILINE, requestBox);
    FillRequestBoxFromContent(
        BuildContent(fdp, Notification::NotificationContent::Type::LONG_TEXT),
        Notification::NotificationContent::Type::LONG_TEXT, requestBox);
    FillRequestBoxFromContent(
        BuildContent(fdp, Notification::NotificationContent::Type::BASIC_TEXT),
        Notification::NotificationContent::Type::BASIC_TEXT, requestBox);
    FillRequestBoxFromContent(
        BuildContent(fdp, Notification::NotificationContent::Type::LIVE_VIEW),
        Notification::NotificationContent::Type::LIVE_VIEW, requestBox);
}

void FuzzSetNotificationButtons(FuzzedDataProvider &fdp)
{
    {
        sptr<Notification::NotificationRequest> emptyRequest(new Notification::NotificationRequest());
        auto requestBox = std::make_shared<Notification::NotificationRequestBox>();
        FillRequestBoxButtons(emptyRequest, DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE,
            Notification::NotificationConstant::SlotType::OTHER, requestBox);
    }

    {
        auto request = BuildRequest(fdp, Notification::NotificationContent::Type::BASIC_TEXT,
            Notification::NotificationConstant::SlotType::SOCIAL_COMMUNICATION, false, false);
        AddButtons(fdp, request, true);
        auto requestBox = std::make_shared<Notification::NotificationRequestBox>();
        FillRequestBoxButtons(request, DistributedHardware::DmDeviceType::DEVICE_TYPE_PAD,
            Notification::NotificationConstant::SlotType::SOCIAL_COMMUNICATION, requestBox);
    }

    {
        auto request = BuildRequest(fdp, Notification::NotificationContent::Type::BASIC_TEXT,
            Notification::NotificationConstant::SlotType::SOCIAL_COMMUNICATION, false, false);
        AddButtons(fdp, request, true);
        auto requestBox = std::make_shared<Notification::NotificationRequestBox>();
        FillRequestBoxButtons(request, DistributedHardware::DmDeviceType::DEVICE_TYPE_WATCH,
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
    FillRequestBoxFromContent(request->GetContent(), request->GetNotificationType(), requestBox);
    FillRequestBoxButtons(request, DistributedHardware::DmDeviceType::DEVICE_TYPE_PAD,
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
    Notification::NotificationRequestBox basicBox(BuildDecodeBox(fdp, false));
    sptr<Notification::NotificationRequest> request(new Notification::NotificationRequest());
    FillRequestFromReminderFields(basicBox, request);
    FillRequestFromContent(basicBox, request, false,
        static_cast<int32_t>(Notification::NotificationContent::Type::LONG_TEXT));
    FillRequestFromBasicContent(basicBox, request,
        static_cast<int32_t>(Notification::NotificationContent::Type::BASIC_TEXT));
    FillRequestFromBasicContent(basicBox, request,
        static_cast<int32_t>(Notification::NotificationContent::Type::MULTILINE));
    FillRequestFromBasicContent(basicBox, request,
        static_cast<int32_t>(Notification::NotificationContent::Type::PICTURE));
    FillRequestFromBasicContent(basicBox, request,
        static_cast<int32_t>(Notification::NotificationContent::Type::CONVERSATION));

    Notification::NotificationRequestBox liveViewBox(BuildDecodeBox(fdp, true));
    FillRequestFromContent(liveViewBox, request, true,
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
