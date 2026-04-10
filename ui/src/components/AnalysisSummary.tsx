import React from "react";
import ScoreDisplay from "./ScoreDisplay";
import { Card, CardBody, EmptyState } from "./ui";

type Props = {
  score?: number | null;
  label?: string | null;
  confidence?: number | null;
  technical?: number | null;
  linguistic?: number | null;
  social?: number | null;
  domain?: number | null;
  aiScore?: number | null;
};

const AnalysisSummary: React.FC<Props> = (props) => {
  if (
    props.score === null ||
    props.score === undefined ||
    Number.isNaN(props.score)
  ) {
    return (
      <Card>
        <CardBody>
          <EmptyState
            icon="◎"
            title="No analysis yet"
            description="Run an analysis to see the overall risk score, breakdown, and confidence details here."
          />
        </CardBody>
      </Card>
    );
  }

  return <ScoreDisplay {...props} />;
};

export default AnalysisSummary;
