// SPDX-License-Identifier: MIT
// Author: Dinesh Seveti
pragma solidity 0.8.28;

contract DeviceRegistry {
    enum Role { None, Controller, Gateway, AvatarNode }
    enum Status { Unregistered, Active, Revoked }

    struct Device {
        bytes32 publicKeyReference;
        Role role;
        Status status;
    }

    address public immutable administrator = msg.sender;
    mapping(bytes32 => Device) public devices;

    error AdministratorOnly();
    error InvalidDevice();
    error DeviceAlreadyRegistered();
    error DeviceNotActive();

    event DeviceRegistered(
        bytes32 indexed deviceId,
        bytes32 publicKeyReference,
        Role role
    );
    event DeviceRevoked(bytes32 indexed deviceId);

    modifier onlyAdministrator() {
        if (msg.sender != administrator) revert AdministratorOnly();
        _;
    }

    function register(bytes32 deviceId, bytes32 publicKeyReference, Role role)
        external onlyAdministrator
    {
        if (deviceId == bytes32(0) || publicKeyReference == bytes32(0) || role == Role.None) {
            revert InvalidDevice();
        }
        if (devices[deviceId].status != Status.Unregistered) {
            revert DeviceAlreadyRegistered();
        }

        devices[deviceId] = Device(publicKeyReference, role, Status.Active);
        emit DeviceRegistered(deviceId, publicKeyReference, role);
    }

    function isAuthorized(bytes32 deviceId, bytes32 publicKeyReference, Role role)
        external view returns (bool)
    {
        Device storage device = devices[deviceId];
        return device.status == Status.Active &&
            device.role == role &&
            device.publicKeyReference == publicKeyReference;
    }

    function revoke(bytes32 deviceId) external onlyAdministrator {
        Device storage device = devices[deviceId];
        if (device.status != Status.Active) revert DeviceNotActive();

        device.status = Status.Revoked;
        emit DeviceRevoked(deviceId);
    }
}