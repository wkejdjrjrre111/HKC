// hkc_anim.h —— 调用系统自带的 Animation 组件（UIAnimation.dll，即 Windows Animation Manager）
// MinGW 没带 uianimation.h，这里按 UIAnimation.dll 类型库里的 vtbl 顺序手工声明接口。
#pragma once
#include <windows.h>
#include <objbase.h>

typedef double UI_ANIMATION_SECONDS;

typedef enum { UI_ANIMATION_UPDATE_NO_CHANGE = 0, UI_ANIMATION_UPDATE_VARIABLES_CHANGED = 1 } UI_ANIMATION_UPDATE_RESULT;
typedef enum { UI_ANIMATION_MANAGER_IDLE = 0, UI_ANIMATION_MANAGER_BUSY = 1 } UI_ANIMATION_MANAGER_STATUS;
typedef enum { UI_ANIMATION_IDLE_BEHAVIOR_CONTINUE = 0, UI_ANIMATION_IDLE_BEHAVIOR_DISABLE = 1 } UI_ANIMATION_IDLE_BEHAVIOR;
typedef enum { UI_ANIMATION_SCHEDULING_SUCCEEDED = 0, UI_ANIMATION_SCHEDULING_ALREADY_EXISTS = 1,
               UI_ANIMATION_SCHEDULING_CANCELLED = 2 } UI_ANIMATION_SCHEDULING_RESULT;
typedef enum { UI_ANIMATION_MODE_DISABLED = 0, UI_ANIMATION_MODE_SYSTEM = 1, UI_ANIMATION_MODE_APPLICATION = 2 } UI_ANIMATION_MODE;
typedef enum { UI_ANIMATION_STORYBOARD_IDLE = 0, UI_ANIMATION_STORYBOARD_SCHEDULED = 1, UI_ANIMATION_STORYBOARD_ACTIVE = 2 } UI_ANIMATION_STORYBOARD_STATUS;

struct IUIAnimationVariable;
struct IUIAnimationTransition;
struct IUIAnimationStoryboard;
struct IUIAnimationTimerUpdateHandler;

struct IUIAnimationVariable : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE GetValue(double* value) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetFinalValue(double* value) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetPreviousValue(double* value) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetIntegerValue(int* value) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetFinalIntegerValue(int* value) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetPreviousIntegerValue(int* value) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetCurrentStoryboard(IUIAnimationStoryboard** storyboard) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetLowerBound(double bound) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetUpperBound(double bound) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetRoundingMode(int mode) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetTag(IUnknown* object, UINT32 id) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetTag(IUnknown** object, UINT32* id) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetVariableChangeHandler(IUnknown* handler) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetVariableIntegerChangeHandler(IUnknown* handler) = 0;
};

struct IUIAnimationTransition : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE SetInitialValue(double value) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetInitialVelocity(double velocity) = 0;
    virtual HRESULT STDMETHODCALLTYPE IsDurationKnown() = 0;
    virtual HRESULT STDMETHODCALLTYPE GetDuration(double* duration) = 0;
};

struct IUIAnimationStoryboard : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE AddTransition(IUIAnimationVariable* var, IUIAnimationTransition* trans) = 0;
    virtual HRESULT STDMETHODCALLTYPE AddKeyframeAtOffset(IUIAnimationVariable* var, void* keyframe, void** newKeyframe) = 0;
    virtual HRESULT STDMETHODCALLTYPE AddKeyframeAfterTransition(IUIAnimationTransition* trans, void** keyframe) = 0;
    virtual HRESULT STDMETHODCALLTYPE AddTransitionAtKeyframe(IUIAnimationVariable* var, IUIAnimationTransition* trans, void* keyframe) = 0;
    virtual HRESULT STDMETHODCALLTYPE AddTransitionBetweenKeyframes(IUIAnimationVariable* var, IUIAnimationTransition* trans, void* start, void* end) = 0;
    virtual HRESULT STDMETHODCALLTYPE RepeatBetweenKeyframes(IUIAnimationVariable* var, void* start, void* end) = 0;
    virtual HRESULT STDMETHODCALLTYPE HoldVariable(IUIAnimationVariable* var) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetLongestAcceptableDelay(double delay) = 0;
    virtual HRESULT STDMETHODCALLTYPE Schedule(UI_ANIMATION_SECONDS offset, UI_ANIMATION_SCHEDULING_RESULT* result) = 0;
    virtual HRESULT STDMETHODCALLTYPE Conclude() = 0;
    virtual HRESULT STDMETHODCALLTYPE Finish(UI_ANIMATION_SECONDS time) = 0;
    virtual HRESULT STDMETHODCALLTYPE Abandon() = 0;
    virtual HRESULT STDMETHODCALLTYPE SetTag(IUnknown* object, UINT32 id) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetTag(IUnknown** object, UINT32* id) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetStatus(UI_ANIMATION_STORYBOARD_STATUS* status) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetElapsedTime(UI_ANIMATION_SECONDS* elapsed) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetStoryboardEventHandler(IUnknown* handler) = 0;
};

struct IUIAnimationManager : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE CreateAnimationVariable(double initialValue, IUIAnimationVariable** variable) = 0;
    virtual HRESULT STDMETHODCALLTYPE ScheduleTransition(IUIAnimationVariable* var, IUIAnimationTransition* trans, UI_ANIMATION_SECONDS delay) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateStoryboard(IUIAnimationStoryboard** storyboard) = 0;
    virtual HRESULT STDMETHODCALLTYPE FinishAllStoryboards(UI_ANIMATION_SECONDS maximum) = 0;
    virtual HRESULT STDMETHODCALLTYPE AbandonAllStoryboards() = 0;
    virtual HRESULT STDMETHODCALLTYPE Update(UI_ANIMATION_SECONDS timeNow, UI_ANIMATION_UPDATE_RESULT* result) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetVariableFromTag(IUnknown* object, UINT32 id, IUIAnimationVariable** var) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetStoryboardFromTag(IUnknown* object, UINT32 id, IUIAnimationStoryboard** storyboard) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetStatus(UI_ANIMATION_MANAGER_STATUS* status) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetAnimationMode(UI_ANIMATION_MODE mode) = 0;
    virtual HRESULT STDMETHODCALLTYPE Pause() = 0;
    virtual HRESULT STDMETHODCALLTYPE Resume() = 0;
    virtual HRESULT STDMETHODCALLTYPE SetManagerEventHandler(IUnknown* handler) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetCancelPriorityComparison(IUnknown* cmp) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetTrimPriorityComparison(IUnknown* cmp) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetCompressPriorityComparison(IUnknown* cmp) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetConcludePriorityComparison(IUnknown* cmp) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetDefaultLongestAcceptableDelay(UI_ANIMATION_SECONDS delay) = 0;
    virtual HRESULT STDMETHODCALLTYPE Shutdown() = 0;
};

struct IUIAnimationTransitionLibrary : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE CreateInstantaneousTransition(double finalValue, IUIAnimationTransition** trans) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateConstantTransition(double duration, IUIAnimationTransition** trans) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateDiscreteTransition(double delay, double finalValue, double hold, IUIAnimationTransition** trans) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateLinearTransition(double duration, double finalValue, IUIAnimationTransition** trans) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateLinearTransitionFromSpeed(double speed, double finalValue, IUIAnimationTransition** trans) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateSinusoidalTransitionFromVelocity(double duration, double period, IUIAnimationTransition** trans) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateSinusoidalTransitionFromRange(double duration, double minValue, double maxValue, double period, int slope, IUIAnimationTransition** trans) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateAccelerateDecelerateTransition(double duration, double finalValue, double normAccel, double normDecel, IUIAnimationTransition** trans) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateReversalTransition(double duration, IUIAnimationTransition** trans) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateCubicTransition(double duration, double finalValue, double finalVelocity, IUIAnimationTransition** trans) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateSmoothStopTransition(double duration, double finalValue, IUIAnimationTransition** trans) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateParabolicTransitionFromAcceleration(double finalValue, double finalVelocity, double acceleration, IUIAnimationTransition** trans) = 0;
};

struct IUIAnimationTimer : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE SetTimerUpdateHandler(IUIAnimationTimerUpdateHandler* handler, UI_ANIMATION_IDLE_BEHAVIOR behavior) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetTimerEventHandler(IUnknown* handler) = 0;
    virtual HRESULT STDMETHODCALLTYPE Enable() = 0;
    virtual HRESULT STDMETHODCALLTYPE Disable() = 0;
    virtual HRESULT STDMETHODCALLTYPE IsEnabled() = 0;
    virtual HRESULT STDMETHODCALLTYPE GetTime(UI_ANIMATION_SECONDS* time) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetFrameRateThreshold(UINT fps) = 0;
};

struct IUIAnimationTimerUpdateHandler : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE OnUpdate(UI_ANIMATION_SECONDS timeNow, UI_ANIMATION_UPDATE_RESULT* result) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetTimerClientEventHandler(IUnknown* handler) = 0;
    virtual HRESULT STDMETHODCALLTYPE ClearTimerClientEventHandler() = 0;
};

static const CLSID kCLSID_UIAnimationManager = {0x4C1FC63A, 0x695C, 0x47E8, {0xA3, 0x39, 0x1A, 0x19, 0x4B, 0xE3, 0xD0, 0xB8}};
static const CLSID kCLSID_UIAnimationTimer = {0xBFCD4A0C, 0x06B6, 0x4384, {0xB7, 0x68, 0x0D, 0xAA, 0x79, 0x2C, 0x38, 0x0E}};
static const CLSID kCLSID_UIAnimationTransitionLibrary = {0x1D6322AD, 0xAA85, 0x4EF5, {0xA8, 0x28, 0x86, 0xD7, 0x10, 0x67, 0xD1, 0x45}};

static const IID kIID_IUIAnimationManager = {0x9169896C, 0xAC8D, 0x4E7D, {0x94, 0xE5, 0x67, 0xFA, 0x4D, 0xC2, 0xF2, 0xE8}};
static const IID kIID_IUIAnimationVariable = {0x8CEEB155, 0x2849, 0x4CE5, {0x94, 0x48, 0x91, 0xFF, 0x70, 0xE1, 0xE4, 0xD9}};
static const IID kIID_IUIAnimationStoryboard = {0xA8FF128F, 0x9BF9, 0x4AF1, {0x9E, 0x67, 0xE5, 0xE4, 0x10, 0xDE, 0xFB, 0x84}};
static const IID kIID_IUIAnimationTransition = {0xDC6CE252, 0xF731, 0x41CF, {0xB6, 0x10, 0x61, 0x4B, 0x6C, 0xA0, 0x49, 0xAD}};
static const IID kIID_IUIAnimationTransitionLibrary = {0xCA5A14B1, 0xD24F, 0x48B8, {0x8F, 0xE4, 0xC7, 0x81, 0x69, 0xBA, 0x95, 0x4E}};
static const IID kIID_IUIAnimationTimer = {0x6B0EFAD1, 0xA053, 0x41D6, {0x90, 0x85, 0x33, 0xA6, 0x89, 0x14, 0x46, 0x65}};
