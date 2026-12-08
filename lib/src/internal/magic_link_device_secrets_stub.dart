import 'magic_link_device_secrets.dart';

/// iOS, Android and the other native platforms keep the request record,
/// secret included, in secure storage: no derived source.
MagicLinkDeviceSecrets? platformMagicLinkDeviceSecrets() => null;
