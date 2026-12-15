import com.licel.jcardsim.smartcardio.CardSimulator;
import com.licel.jcardsim.utils.AIDUtil;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;

/**
 * Serves a card in jCardSim to tests/hardware/simulator.py over TCP: each APDU after its length
 * in four bytes, each answer as the length of its data in four bytes, the data and the status word.
 * An APDU of no bytes swaps in a card that nothing was done to.
 */
public class KeycardSimulator {
  private static void install(CardSimulator card, int applet, int instance, String name) {
    byte[] aid = {(byte) 0xA0, 0x00, 0x00, 0x08, 0x04, 0x00, 0x01, (byte) applet, (byte) instance};
    byte[] parameters = new byte[aid.length + 1];
    parameters[0] = (byte) aid.length;
    System.arraycopy(aid, 0, parameters, 1, aid.length);
    card.installApplet(
        AIDUtil.create(aid), "im.status.keycard." + name, parameters, (short) 0, (byte) parameters.length);
  }

  private static void installApplets(CardSimulator card) {
    install(card, 1, 1, "KeycardApplet");
    install(card, 1, 2, "KeycardApplet");
    install(card, 4, 1, "IdentApplet");
  }

  public static void main(String[] args) throws Exception {
    CardSimulator card = new CardSimulator();
    installApplets(card);

    ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
    System.out.println("listening " + server.getInetAddress().getHostAddress() + ":" + server.getLocalPort());
    System.out.flush();

    while (true) {
      try (Socket socket = server.accept()) {
        socket.setTcpNoDelay(true);
        DataInputStream in = new DataInputStream(socket.getInputStream());
        DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
        // A new connection stands for a card put on the reader again.
        card.reset();
        while (true) {
          byte[] apdu;
          try {
            apdu = new byte[in.readInt()];
          } catch (EOFException e) {
            break;
          }
          in.readFully(apdu);
          byte[] answer;
          if (apdu.length == 0) {
            card.resetRuntime();
            installApplets(card);
            answer = new byte[] {(byte) 0x90, 0x00};
          } else {
            answer = card.transmitCommand(apdu);
          }
          out.writeInt(answer.length - 2);
          out.write(answer);
          out.flush();
        }
      } catch (Exception e) {
        System.err.println("session: " + e);
      }
    }
  }
}
