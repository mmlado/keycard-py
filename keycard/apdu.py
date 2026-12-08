'''
This module provides a class for APDU (Application Protocol Data Unit)
responses and functions to build a command and to read a reply.
'''

from dataclasses import dataclass

from . import constants
from .exceptions import APDUError


@dataclass
class APDUResponse:
    '''
    Represents a response to an APDU (Application Protocol Data Unit) command.

    Attributes:
        data (bytes): The response data returned from the APDU command.
        status_word (int): The status word indicating the result of the APDU
            command.
    '''
    data: bytes
    status_word: int

    def __str__(self) -> str:
        return (
            f'APDUResponse(data={self.data.hex()}, '
            f'status_word={hex(self.status_word)})'
        )


def command(
    cla: int,
    ins: int,
    p1: int,
    p2: int,
    data: bytes = b''
) -> bytes:
    '''
    Builds a command APDU: the four header bytes, Lc and the data.

    Args:
        cla (int): The class byte.
        ins (int): The instruction byte.
        p1 (int): The first parameter byte.
        p2 (int): The second parameter byte.
        data (bytes): The command data.

    Returns:
        bytes: The command APDU.

    Raises:
        ValueError: If the data is longer than 255 bytes.
    '''
    if len(data) > 255:
        raise ValueError(
            f'Command data is {len(data)} bytes, at most 255 fit in one APDU')

    return bytes([cla, ins, p1, p2, len(data)]) + data


def response_data(response: APDUResponse) -> bytes:
    '''
    Gives the data of a response that succeeded.

    Args:
        response (APDUResponse): The response to check.

    Returns:
        bytes: The response data.

    Raises:
        APDUError: If the status word is not 0x9000.
    '''
    if response.status_word != constants.SW_SUCCESS:
        raise APDUError(response.status_word)

    return response.data
