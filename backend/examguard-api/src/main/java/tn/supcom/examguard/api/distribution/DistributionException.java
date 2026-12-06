package tn.supcom.examguard.api.distribution;

public final class DistributionException extends RuntimeException {
    private final int status;
    private final String code;

    public DistributionException(int status, String code, String safeMessage) {
        this(status, code, safeMessage, null);
    }

    public DistributionException(int status, String code, String safeMessage, Throwable cause) {
        super(safeMessage, cause);
        this.status = status;
        this.code = code;
    }

    public int status() {
        return status;
    }

    public String code() {
        return code;
    }
}
