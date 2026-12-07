package tn.supcom.examguard.marking.seal;

import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Font;
import java.awt.RenderingHints;
import java.awt.geom.Path2D;
import java.awt.image.BufferedImage;
import java.security.SecureRandom;
import java.util.random.RandomGenerator;

/** Generic ExamGuard artwork, generated locally without any personal data. */
public final class SealArtwork {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final BufferedImage TEMPLATE = draw();

    private SealArtwork() { }

    public static BufferedImage create() {
        return create(RANDOM);
    }

    static BufferedImage create(RandomGenerator random) {
        int size = PngSeal.SIZE;
        var image = new BufferedImage(size, size, BufferedImage.TYPE_INT_RGB);
        byte[] grain = new byte[size * size * 3];
        random.nextBytes(grain);
        int i = 0;
        for (int y = 0; y < size; y++) {
            for (int x = 0; x < size; x++) {
                int color = TEMPLATE.getRGB(x, y);
                int pixel = 0;
                for (int shift = 16; shift >= 0; shift -= 8) {
                    // Sum three independent uniform draws (3, 3 and 2 bits).
                    // The grain tapers at both ends and uses one random byte per channel.
                    int bits = Byte.toUnsignedInt(grain[i++]);
                    int offset = (bits & 7) + ((bits >>> 3) & 7) + (bits >>> 6) - 8;
                    int value = ((color >>> shift) & 255) + offset;
                    pixel |= Math.clamp(value, 0, 255) << shift;
                }
                image.setRGB(x, y, pixel);
            }
        }
        return image;
    }

    private static BufferedImage draw() {
        var image = new BufferedImage(256, 256, BufferedImage.TYPE_INT_RGB);
        var g = image.createGraphics();
        try {
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setColor(new Color(239, 246, 245));
            g.fillRect(0, 0, 256, 256);
            g.translate(128, 128);
            g.setColor(new Color(15, 58, 80));
            g.setStroke(new BasicStroke(3));
            g.drawOval(-121, -121, 242, 242);
            g.setStroke(new BasicStroke(1));
            for (int k = 0; k < 16; k++) {
                g.setColor(k % 2 == 0 ? new Color(23, 112, 124) : new Color(39, 70, 97));
                var line = new Path2D.Double();
                for (int i = 0; i <= 1440; i++) {
                    double a = Math.PI * i / 720;
                    double r = 95 + 19 * Math.cos(18 * a + k * Math.PI / 8);
                    if (i == 0) line.moveTo(r, 0);
                    else line.lineTo(r * Math.cos(a), r * Math.sin(a));
                }
                g.draw(line);
            }
            g.setColor(new Color(15, 58, 80));
            g.fillOval(-70, -70, 140, 140);
            g.setColor(new Color(228, 247, 242));
            g.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 53));
            g.drawString("EG", -g.getFontMetrics().stringWidth("EG") / 2, 9);
            g.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 13));
            g.drawString("EXAMGUARD", -g.getFontMetrics().stringWidth("EXAMGUARD") / 2, 35);
        } finally {
            g.dispose();
        }
        return image;
    }
}
