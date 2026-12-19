#ifndef SUBCONVERTER_POLICY_TARGET_KIND_H
#define SUBCONVERTER_POLICY_TARGET_KIND_H

namespace subscription {

enum class TargetKind {
  Clash,
  ClashR,
  Surge,
  Surfboard,
  Loon,
  Stash,
  Quan,
  QuanX,
  Mellow,
  SingBox,
  SingleLink,
  SSD,
  SSSub,
  V2RayN,
  V2RayNG,
  Shadowrocket,
};

constexpr bool isSimpleTarget(TargetKind kind) {
  switch (kind) {
  case TargetKind::SingleLink:
  case TargetKind::SSD:
  case TargetKind::SSSub:
  case TargetKind::V2RayN:
  case TargetKind::V2RayNG:
  case TargetKind::Shadowrocket:
    return true;
  default:
    return false;
  }
}

} // namespace subscription

#endif
